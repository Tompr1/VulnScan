"""
Entra ID Protection reader: does the tenant have Microsoft Entra ID P2, and
if so, its ``leakedCredentials`` risk detections.

- licences: GET /subscribedSkus (LicenseAssignment.Read.All, or the
  Directory.Read.All already granted for the admin roles). P2 is recognised
  by its service plan, whatever the product carrying it (Entra ID P2,
  Microsoft 365 E5, EMS E5, trials…), on a subscription still active.
- detections: GET /identityProtection/riskDetections
  (IdentityRiskEvent.Read.All, Entra ID P2).

Without P2 the detections are not requested at all. When the licences
cannot be read, the detections are tried anyway: Graph refusing them for a
licence reason says the same thing.

- subscribedSku:  https://learn.microsoft.com/graph/api/resources/subscribedsku
- riskDetection:  https://learn.microsoft.com/graph/api/resources/riskdetection
- service plans:  https://learn.microsoft.com/entra/identity/users/licensing-service-plan-reference
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from app.identity.protection.domain import (
    LEAKED_CREDENTIALS,
    LeakedCredentialDetection,
    ProtectionReading,
    TenantLicence,
)
from app.identity.source import DirectoryCheck
from app.inventory.intune.graph_client import GraphClient, GraphError, GraphLicenseError, GraphPermissionError

logger = logging.getLogger(__name__)

SKUS_PATH = "/subscribedSkus"
RISK_DETECTIONS_PATH = "/identityProtection/riskDetections"
LICENCE_PERMISSION = "LicenseAssignment.Read.All (or Directory.Read.All)"
RISK_PERMISSION = "IdentityRiskEvent.Read.All"
# The "Microsoft Entra ID P2" service plan (AAD_PREMIUM_P2), in every product that includes it.
P2_SERVICE_PLAN_ID = "eec0eb4f-6444-4f95-aba0-50c24d67f998"
# Subscription states that still give the service ("warning": expired, in its grace period).
_ACTIVE_SKU_STATES = frozenset({"enabled", "warning"})
_LEAKED_CREDENTIALS_FILTER = f"riskEventType eq '{LEAKED_CREDENTIALS}'"
_PAGE_SIZE = 500  # Graph's maximum for riskDetections

NO_P2 = ("the tenant has no Microsoft Entra ID P2: the credentials Microsoft found in leaks cannot be read "
         "(the XposedOrNot and h8mail checks still run)")


class _GraphModel(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True, populate_by_name=True)


class GraphServicePlan(_GraphModel):
    service_plan_id: str = Field(alias="servicePlanId", default="")
    service_plan_name: str | None = Field(alias="servicePlanName", default=None)
    provisioning_status: str | None = Field(alias="provisioningStatus", default=None)


class GraphPrepaidUnits(_GraphModel):
    enabled: int = 0
    warning: int = 0


class GraphSubscribedSku(_GraphModel):
    sku_part_number: str = Field(alias="skuPartNumber", default="")
    capability_status: str = Field(alias="capabilityStatus", default="")
    prepaid_units: GraphPrepaidUnits | None = Field(alias="prepaidUnits", default=None)
    service_plans: list[GraphServicePlan] = Field(alias="servicePlans", default_factory=list)

    @field_validator("service_plans", mode="before")
    @classmethod
    def _none_is_empty(cls, value):
        return value or []

    @property
    def gives_p2(self) -> bool:
        if self.capability_status.lower() not in _ACTIVE_SKU_STATES:
            return False
        units = self.prepaid_units
        if units is not None and units.enabled + units.warning <= 0:
            return False
        return any(
            plan.service_plan_id.lower() == P2_SERVICE_PLAN_ID and (plan.provisioning_status or "").lower() != "disabled"
            for plan in self.service_plans
        )


class GraphRiskDetection(_GraphModel):
    id: str = Field(min_length=1, max_length=128)
    risk_event_type: str = Field(alias="riskEventType", default="")
    risk_state: str = Field(alias="riskState", default="", max_length=32)
    risk_level: str | None = Field(alias="riskLevel", default=None, max_length=16)
    risk_detail: str | None = Field(alias="riskDetail", default=None, max_length=64)
    user_id: str = Field(alias="userId", min_length=1, max_length=128)
    user_principal_name: str | None = Field(alias="userPrincipalName", default=None, max_length=255)
    activity_at: datetime | None = Field(alias="activityDateTime", default=None)
    detected_at: datetime = Field(alias="detectedDateTime")
    last_updated_at: datetime | None = Field(alias="lastUpdatedDateTime", default=None)

    @field_validator("activity_at", "detected_at", "last_updated_at")
    @classmethod
    def _aware(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)

    def detection(self) -> LeakedCredentialDetection:
        return LeakedCredentialDetection(
            id=self.id, user_id=self.user_id, user_principal_name=self.user_principal_name or "",
            detected_at=self.detected_at, risk_state=self.risk_state, risk_level=self.risk_level,
            risk_detail=self.risk_detail, activity_at=self.activity_at, last_updated_at=self.last_updated_at,
        )


class EntraProtectionReader:
    def __init__(self, client: GraphClient) -> None:
        self._client = client

    def licence(self) -> TenantLicence:
        try:
            rows = list(self._client.get_all(SKUS_PATH, permission=LICENCE_PERMISSION))
        except GraphPermissionError as exc:
            return TenantLicence(None, f"licences: {exc}")
        skus = [sku for sku in (_parse(GraphSubscribedSku, raw) for raw in rows) if sku is not None]
        carrying = sorted({sku.sku_part_number or "?" for sku in skus if sku.gives_p2})
        if carrying:
            return TenantLicence(True, "Microsoft Entra ID P2 through " + ", ".join(carrying))
        return TenantLicence(False, "no active subscription includes Microsoft Entra ID P2")

    def read(self) -> ProtectionReading:
        """Never raises for a missing licence or permission (the reading says
        so); other Graph errors (outage, throttling) propagate."""
        licence = self.licence()
        if licence.p2 is False:
            return ProtectionReading(licence, None, NO_P2)
        try:
            detections = self.leaked_credentials()
        except GraphLicenseError:
            return ProtectionReading(TenantLicence(False, "Microsoft Graph refused the risk detections for a licence "
                                                          "reason"), None, NO_P2)
        except GraphPermissionError as exc:
            return ProtectionReading(licence, None, f"leaked credentials detected by Microsoft: {exc}")
        return ProtectionReading(licence, tuple(detections))

    def leaked_credentials(self) -> list[LeakedCredentialDetection]:
        rows = self._client.get_all(
            RISK_DETECTIONS_PATH, {"$filter": _LEAKED_CREDENTIALS_FILTER, "$top": _PAGE_SIZE}, permission=RISK_PERMISSION
        )
        detections = []
        for raw in rows:
            row = _parse(GraphRiskDetection, raw)
            # Filtered again here: the answer is trusted for its shape, not for its filter.
            if row is not None and row.risk_event_type == LEAKED_CREDENTIALS:
                detections.append(row.detection())
        return detections

    def checks(self) -> list[DirectoryCheck]:
        """For the connection test: the licence, then whether the detections
        can be read. Never raises: the answer is the list."""
        try:
            licence = self.licence()
        except (GraphError, httpx.HTTPError) as exc:
            licence = TenantLicence(None, f"licences: {exc}")
        label = f"Microsoft Entra ID P2 ({LICENCE_PERMISSION})"
        p2_check = DirectoryCheck("entra_p2", licence.p2 is True, False, f"{label}: {licence.detail}")
        label = f"Leaked credentials detected by Microsoft ({RISK_PERMISSION} + Microsoft Entra ID P2)"
        if licence.p2 is False:
            return [p2_check, DirectoryCheck("leaked_credentials", False, False, f"{label}: not available without P2")]
        try:
            self._client.get(RISK_DETECTIONS_PATH, {"$filter": _LEAKED_CREDENTIALS_FILTER, "$top": 1},
                             permission=RISK_PERMISSION)
        except (GraphError, httpx.HTTPError) as exc:
            return [p2_check, DirectoryCheck("leaked_credentials", False, False, f"{label}: {exc}")]
        return [p2_check, DirectoryCheck("leaked_credentials", True, False, label)]


def _parse(model: type[_GraphModel], raw):
    try:
        return model.model_validate(raw)
    except ValidationError as exc:
        logger.warning("Skipping invalid Entra ID %s: %s", model.__name__, exc.errors()[0].get("msg"))
        return None
