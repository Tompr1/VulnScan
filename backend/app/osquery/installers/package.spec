Name: @@NAME@@
Version: @@VERSION@@
Release: @@RELEASE@@
Summary: @@SUMMARY@@
License: Apache-2.0 OR GPL-2.0-only
URL: https://osquery.io
Vendor: v0cday
AutoReqProv: no

%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none
%global _binary_payload w1.gzdio

%description
@@DESCRIPTION@@

%install
mkdir -p "%{buildroot}@@FOLDER@@"
cp -p @@PAYLOAD@@/* "%{buildroot}@@FOLDER@@/"

%files
%defattr(-,root,root,0700)
@@FOLDER@@

%post
@@POST@@

%preun
if [ "$1" -eq 0 ]; then
@@PREUN@@
fi
exit 0
