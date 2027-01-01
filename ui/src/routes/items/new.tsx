import { createFileRoute } from "@tanstack/react-router";
import { z } from "zod";
import { NavBar } from "@/app/NavBar";
import { GeneratorDialog } from "@/features/generator/components/GeneratorDialog";
import { ItemEditor } from "@/features/items/components/ItemEditor";
import { ITEM_KINDS } from "@/lib/backend";

export const Route = createFileRoute("/items/new")({
  validateSearch: z.object({ type: z.enum(ITEM_KINDS).catch("login") }),
  component: NewItemRoute,
});

function NewItemRoute() {
  const { type, vault } = Route.useSearch();
  const navigate = Route.useNavigate();
  return (
    <ItemEditor
      kind={type}
      vault={vault}
      renderGenerator={(apply) => <GeneratorDialog onUse={apply} />}
      navBar={(content) => <NavBar {...content} />}
      onDone={(id) =>
        id
          ? navigate({
              to: "/items/$itemId",
              params: { itemId: id },
              search: ({ type: _, ...rest }) => rest,
            })
          : navigate({ to: "/items", search: ({ type: _, ...rest }) => rest })
      }
    />
  );
}
