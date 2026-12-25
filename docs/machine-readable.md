# Machine-readable documentation

Use the index to select a few relevant pages, or load the complete Markdown collection when an agent needs several runtimes. No account or browser automation is required.

| Resource | Use it for |
| --- | --- |
| [llms.txt](https://rcanoff.github.io/tailcat-rust/llms.txt) | An annotated index grouped by task. |
| [llms-full.txt](https://rcanoff.github.io/tailcat-rust/llms-full.txt) | The complete set of consumer guides in a single document. |
| [Integration checklist](https://rcanoff.github.io/tailcat-rust/integrate.md) | Package names, pairing constraints and checks for generated code. |
| [Sitemap](https://rcanoff.github.io/tailcat-rust/sitemap.xml) | Canonical website pages and hosted API references for crawlers. |

## Read one guide

Each article links to its raw Markdown. For example, fetch the guide to running a service without the navigation, theme or JavaScript:

```sh
curl -fsSL https://rcanoff.github.io/tailcat-rust/guide.md
```

For Swift, read both the [service setup](https://rcanoff.github.io/tailcat-rust/guide.md) and the [Swift client guide](https://rcanoff.github.io/tailcat-rust/ios.md). For version-specific details, follow the package links in the [API reference](api.md).
