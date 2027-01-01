import { useLingui } from "@lingui/react/macro";
import { SearchIcon, XIcon } from "lucide-react";
import { IconButton } from "@/components/IconButton";
import { Input } from "@/components/ui/input";
import { useWideLayout } from "@/lib/wide-layout";
import { useSearchBox } from "../hooks/useSearchBox";
import type { ItemsSearch } from "../types/search";

export function ItemSearchBox({ search }: { search: ItemsSearch }) {
  const { t } = useLingui();
  const { searchRef, setQuery, clear, onKeyDown } = useSearchBox(search);
  // Phones have no `/` key to advertise.
  const placeholder = useWideLayout() ? t`Search (press /)` : t`Search`;
  return (
    <div className="relative min-w-0 max-lg:basis-full lg:min-w-24 lg:flex-1">
      <SearchIcon
        aria-hidden
        className="absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground"
      />
      <Input
        ref={searchRef}
        type="search"
        value={search.q ?? ""}
        onChange={(e) => void setQuery(e.target.value)}
        onKeyDown={onKeyDown}
        placeholder={placeholder}
        aria-label={t`Search items`}
        // Own clear button: the engines' native ones differ and are too small to tap.
        className="pr-8 pl-8 max-md:pr-11 [&::-webkit-search-cancel-button]:appearance-none"
      />
      {search.q && (
        <IconButton
          variant="ghost"
          size="icon-sm"
          label={t`Clear search`}
          className="absolute top-1/2 right-0.5 -translate-y-1/2 max-md:size-11"
          onClick={clear}
        >
          <XIcon />
        </IconButton>
      )}
    </div>
  );
}
