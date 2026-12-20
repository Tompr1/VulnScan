import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App.jsx";
import { OsqueryDownloadPage } from "./design/OsqueryDownload.jsx";
import { shareTokenFromHash } from "./design/osqueryModel.js";
import { ErrorBoundary } from "./components/ErrorBoundary.jsx";
import "./styles/globals.css";
import "./styles/responsive.css";

// A download link (#/osquery-download/<token>) opens its own page, with or
// without a session: it is the link's holder who downloads.
const shareToken = shareTokenFromHash(window.location.hash);

ReactDOM.createRoot(document.getElementById("root")).render(
  <React.StrictMode>
    <ErrorBoundary>
      {shareToken ? <OsqueryDownloadPage token={shareToken}/> : <App />}
    </ErrorBoundary>
  </React.StrictMode>
);
