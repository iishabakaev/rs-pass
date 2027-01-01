import type { ReactNode } from "react";
import { BrandMark } from "@/components/BrandMark";
import { CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

/** Brand mark, page heading and intro of the create, unlock and Emergency Kit screens. */
export function VaultCardHeader({
  title,
  description,
}: {
  title: ReactNode;
  description: ReactNode;
}) {
  return (
    <CardHeader>
      <BrandMark className="mb-2 size-10" />
      <CardTitle level={1}>{title}</CardTitle>
      <CardDescription>{description}</CardDescription>
    </CardHeader>
  );
}
