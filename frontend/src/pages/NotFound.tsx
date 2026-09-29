import { Compass } from "lucide-react";
import { Link } from "react-router";
import { Card, EmptyState } from "../components/ui";

export function NotFound() {
  return (
    <Card>
      <EmptyState title="Page not found" icon={<Compass size={22} />}
                  action={<Link to="/" className="text-sm text-accent-ink hover:underline">Back to the overview</Link>}>
        That address doesn't match any CommitShield page.
      </EmptyState>
    </Card>
  );
}
