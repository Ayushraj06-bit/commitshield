import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";

function App() {
  const [health, setHealth] = useState("checking…");

  useEffect(() => {
    fetch("/api/health")
      .then((r) => r.json())
      .then((body) => setHealth(`API ${body.status}, database ${body.database}`))
      .catch(() => setHealth("API unreachable"));
  }, []);

  return (
    <main>
      <h1>CommitShield</h1>
      <p>{health}</p>
    </main>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
