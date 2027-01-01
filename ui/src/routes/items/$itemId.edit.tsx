import { createFileRoute } from "@tanstack/react-router";
import { NavBar } from "@/app/NavBar";
import { GeneratorDialog } from "@/features/generator/components/GeneratorDialog";
import { ItemEditor } from "@/features/items/components/ItemEditor";

export const Route = createFileRoute("/items/$itemId/edit")({ component: EditItemRoute });

function EditItemRoute() {
  const { itemId } = Route.useParams();
  const navigate = Route.useNavigate();
  return (
    <ItemEditor
      itemId={itemId}
      renderGenerator={(apply) => <GeneratorDialog onUse={apply} />}
      navBar={(content) => <NavBar {...content} />}
      onDone={() => navigate({ to: "/items/$itemId", params: { itemId }, search: (prev) => prev })}
    />
  );
}
