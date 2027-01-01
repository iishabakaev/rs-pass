import { useLingui } from "@lingui/react/macro";
import Markdown, { type Components } from "react-markdown";
import remarkGfm from "remark-gfm";
import { backend } from "@/lib/backend";
import { toastError } from "@/lib/backend-errors";

const SAFE_LINK = /^(https?:|mailto:)/i;

/** Only web and mail links survive; everything else (javascript:, file:, relative) is dropped. */
const safeUrl = (url: string) => (SAFE_LINK.test(url.trim()) ? url : "");

const STYLES =
  "flex flex-col gap-2 px-4 py-3 text-sm break-words [&_blockquote]:border-l-2 [&_blockquote]:pl-3 [&_blockquote]:text-muted-foreground [&_code]:rounded [&_code]:bg-muted [&_code]:px-1 [&_code]:font-mono [&_h1]:text-lg [&_h1]:font-semibold [&_h2]:text-base [&_h2]:font-semibold [&_h3]:font-semibold [&_ol]:list-decimal [&_ol]:pl-5 [&_pre]:overflow-x-auto [&_pre]:rounded-md [&_pre]:bg-muted [&_pre]:p-2 [&_table]:border-collapse [&_td]:border [&_td]:px-2 [&_th]:border [&_th]:px-2 [&_ul]:list-disc [&_ul]:pl-5";

/** Secure note body as Markdown (GFM). Raw HTML is skipped, images show their alt text
 * (no remote loads), links open in the system browser through Rust. */
export function NoteMarkdown({ itemId, body }: { itemId: string; body: string }) {
  const { t } = useLingui();
  const components: Components = {
    a: ({ href, children }) =>
      href ? (
        <a
          href={href}
          className="text-primary underline underline-offset-2"
          onClick={(e) => {
            e.preventDefault();
            backend.itemOpenLink(itemId, href).catch(toastError);
          }}
        >
          {children}
        </a>
      ) : (
        <span>{children}</span>
      ),
    img: ({ alt }) => <span className="text-muted-foreground">{alt}</span>,
    input: ({ checked }) => (
      <span className="mr-1">
        <span aria-hidden>{checked ? "☑" : "☐"}</span>
        <span className="sr-only">{checked ? t`Done:` : t`To do:`}</span>
      </span>
    ),
  };
  return (
    <div className={STYLES}>
      <Markdown remarkPlugins={[remarkGfm]} skipHtml urlTransform={safeUrl} components={components}>
        {body}
      </Markdown>
    </div>
  );
}
