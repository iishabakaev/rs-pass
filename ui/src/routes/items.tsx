import { createFileRoute, Outlet, useMatchRoute } from "@tanstack/react-router";
import { ItemsLayout } from "@/features/items/components/ItemsLayout";
import { itemsSearchSchema } from "@/features/items/types/search";
import { SetupChecklist } from "@/features/onboarding/components/SetupChecklist";

export const Route = createFileRoute("/items")({
  validateSearch: itemsSearchSchema,
  component: ItemsRoute,
});

function ItemsRoute() {
  const search = Route.useSearch();
  const matchRoute = useMatchRoute();
  return (
    <ItemsLayout search={search} detail={!matchRoute({ to: "/items" })} top={<SetupChecklist />}>
      <Outlet />
    </ItemsLayout>
  );
}
