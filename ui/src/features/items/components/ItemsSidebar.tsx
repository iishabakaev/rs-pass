import { useLingui } from "@lingui/react/macro";
import { LayersIcon, StarIcon, TagIcon, Trash2Icon, UserRoundKeyIcon } from "lucide-react";
import type { ItemKind } from "@/lib/backend";
import { useSidebarCounts } from "../hooks/useSidebarCounts";
import { KINDS } from "../types/kinds";
import type { ItemsSearch } from "../types/search";
import { SidebarLink } from "./SidebarLink";
import { SidebarSection as Section } from "./SidebarSection";
import { VaultsSection } from "./VaultsSection";

interface SectionProps {
  search: ItemsSearch;
  onNavigate?: () => void;
}

/** `onNavigate`: a filter was chosen (the narrow-window drawer closes). */
export function ItemsSidebar({
  search,
  onNavigate,
}: {
  search: ItemsSearch;
  onNavigate?: () => void;
}) {
  const { t } = useLingui();
  const { vault } = search;
  const { all, items, tags, kinds, shownKinds, passkeys, showPasskeys } = useSidebarCounts(search);

  return (
    <nav aria-label={t`Vault`} className="flex flex-col gap-5 p-3">
      <VaultsSection active={vault} items={all} onNavigate={onNavigate} />
      <LibrarySection search={search} onNavigate={onNavigate} count={items.length} />
      {(shownKinds.length > 0 || showPasskeys) && (
        <KindsSection
          search={search}
          onNavigate={onNavigate}
          kinds={shownKinds}
          counts={kinds}
          passkeys={showPasskeys ? passkeys : null}
        />
      )}
      {tags.length > 0 && <TagsSection search={search} onNavigate={onNavigate} tags={tags} />}
      <Section title={t`Other`}>
        <SidebarLink
          search={{ view: "trash", vault }}
          active={search.view === "trash"}
          onNavigate={onNavigate}
          icon={Trash2Icon}
        >
          {t`Trash`}
        </SidebarLink>
      </Section>
    </nav>
  );
}

function LibrarySection({ search, onNavigate, count }: SectionProps & { count: number }) {
  const { t } = useLingui();
  const { vault } = search;
  const isAll = !search.view && !search.kind && !search.tag;
  return (
    <Section title={t`Library`}>
      <SidebarLink
        search={{ vault }}
        active={isAll}
        onNavigate={onNavigate}
        icon={LayersIcon}
        count={count}
      >
        {t`All items`}
      </SidebarLink>
      <SidebarLink
        search={{ view: "favorites", vault }}
        active={search.view === "favorites"}
        onNavigate={onNavigate}
        icon={StarIcon}
      >
        {t`Favorites`}
      </SidebarLink>
    </Section>
  );
}

/** `passkeys`: logins holding a passkey, listed after Logins; `null` hides the entry. */
function KindsSection({
  search,
  onNavigate,
  kinds,
  counts,
  passkeys,
}: SectionProps & { kinds: ItemKind[]; counts: Map<string, number>; passkeys: number | null }) {
  const { t, i18n } = useLingui();
  const { vault } = search;
  const passkeyLink = passkeys !== null && (
    <SidebarLink
      key="passkeys"
      search={{ view: "passkeys", vault }}
      active={search.view === "passkeys"}
      onNavigate={onNavigate}
      icon={UserRoundKeyIcon}
      count={passkeys}
    >
      {t`Passkeys`}
    </SidebarLink>
  );
  return (
    <Section title={t`Types`}>
      {!kinds.includes("login") && passkeyLink}
      {kinds.flatMap((kind) => {
        const link = (
          <SidebarLink
            key={kind}
            search={{ kind, vault }}
            active={search.kind === kind}
            onNavigate={onNavigate}
            icon={KINDS[kind].icon}
            count={counts.get(kind)}
          >
            {i18n._(KINDS[kind].plural)}
          </SidebarLink>
        );
        return kind === "login" && passkeyLink ? [link, passkeyLink] : [link];
      })}
    </Section>
  );
}

function TagsSection({ search, onNavigate, tags }: SectionProps & { tags: string[] }) {
  const { t } = useLingui();
  const { vault } = search;
  return (
    <Section title={t`Tags`}>
      {tags.map((tag) => (
        <SidebarLink
          key={tag}
          search={{ tag, vault }}
          active={search.tag === tag}
          onNavigate={onNavigate}
          icon={TagIcon}
        >
          {tag}
        </SidebarLink>
      ))}
    </Section>
  );
}
