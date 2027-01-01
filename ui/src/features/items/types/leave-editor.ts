interface EditorLocation {
  pathname: string;
  search: object;
}

const newItemKind = (search: object) => ("type" in search ? search.type : undefined);

/**
 * Navigation that unmounts the item editor and drops its draft: another route, or another
 * `type` on `/items/new`. Search-only changes (list filter, query) keep the editor mounted.
 */
export function leavesEditor(current: EditorLocation, next: EditorLocation): boolean {
  return (
    current.pathname !== next.pathname || newItemKind(current.search) !== newItemKind(next.search)
  );
}
