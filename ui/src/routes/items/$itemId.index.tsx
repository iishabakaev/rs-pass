import { createFileRoute } from "@tanstack/react-router";
import { NavBar } from "@/app/NavBar";
import { BackToList } from "@/features/items/components/BackToList";
import { ItemDetailView } from "@/features/items/components/ItemDetailView";
import { HotpAuthority } from "@/features/totp/components/HotpAuthority";
import { HotpCode } from "@/features/totp/components/HotpCode";
import { TotpCode } from "@/features/totp/components/TotpCode";

export const Route = createFileRoute("/items/$itemId/")({ component: ItemRoute });

function ItemRoute() {
  const { itemId } = Route.useParams();
  const search = Route.useSearch();
  return (
    <>
      <NavBar start={<BackToList search={search} />} />
      <ItemDetailView
        key={itemId}
        itemId={itemId}
        renderHotpAuthority={(id, editable) => <HotpAuthority itemId={id} editable={editable} />}
        renderCustomHotp={(field, editable, id) => (
          <HotpCode
            key={field.id}
            itemId={id}
            source={field.hotp ?? undefined}
            editable={editable}
          />
        )}
        renderTotp={(item, editable) =>
          item.hotp ? (
            <HotpCode key={item.id} itemId={item.id} editable={editable} />
          ) : (
            <TotpCode key={item.id} itemId={item.id} />
          )
        }
        navBar={(content) => <NavBar {...content} />}
      />
    </>
  );
}
