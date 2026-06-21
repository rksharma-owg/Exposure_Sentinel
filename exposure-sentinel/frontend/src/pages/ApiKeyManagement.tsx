import SetupWizard from "./SetupWizard";

/** Alias route — same page reachable at /api-keys and /setup. */
export default function ApiKeyManagement() {
  return <SetupWizard />;
}
