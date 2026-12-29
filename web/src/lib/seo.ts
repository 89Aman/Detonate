import { useEffect } from "react";

interface PageMetaOptions {
  title: string;
  description?: string;
  canonicalPath?: string;
  noindex?: boolean;
}

function setMetaTag(selector: string, attrName: string, attrValue: string, content: string) {
  let el = document.head.querySelector<HTMLMetaElement>(selector);
  if (!el) {
    el = document.createElement("meta");
    el.setAttribute(attrName, attrValue);
    document.head.appendChild(el);
  }
  el.setAttribute("content", content);
}

export function usePageMeta({ title, description, canonicalPath, noindex = false }: PageMetaOptions) {
  useEffect(() => {
    document.title = title;

    if (description) {
      setMetaTag('meta[name="description"]', "name", "description", description);
      setMetaTag('meta[property="og:description"]', "property", "og:description", description);
      setMetaTag('meta[name="twitter:description"]', "name", "twitter:description", description);
    }

    setMetaTag('meta[property="og:title"]', "property", "og:title", title);
    setMetaTag('meta[name="twitter:title"]', "name", "twitter:title", title);
    setMetaTag(
      'meta[name="robots"]',
      "name",
      "robots",
      noindex
        ? "noindex, nofollow"
        : "index, follow, max-image-preview:large, max-snippet:-1, max-video-preview:-1",
    );

    if (canonicalPath) {
      const href = `https://web-liart-seven-93.vercel.app${canonicalPath}`;
      let link = document.head.querySelector<HTMLLinkElement>('link[rel="canonical"]');
      if (!link) {
        link = document.createElement("link");
        link.setAttribute("rel", "canonical");
        document.head.appendChild(link);
      }
      link.setAttribute("href", href);
      setMetaTag('meta[property="og:url"]', "property", "og:url", href);
    }
  }, [title, description, canonicalPath, noindex]);
}
