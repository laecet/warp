//! Pages a browser lands on outside the console: the end of a sign-in, a
//! sign-out, a refused request. One template keeps them in the console's look.

/// What the page reports, which picks its glyph.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    /// A step finished as hoped.
    Done,
    /// A request was refused or a step failed.
    Failed,
    /// A statement with no outcome to mark.
    Plain,
}

const MARK_PATH: &str = "M25.946 44.938c-.664.845-2.021.375-2.021-.698V33.937a2.26 2.26 0 0 0-2.262-2.262H10.287c-.92 0-1.456-1.04-.92-1.788l7.48-10.471c1.07-1.497 0-3.578-1.842-3.578H1.237c-.92 0-1.456-1.04-.92-1.788L10.013.474c.214-.297.556-.474.92-.474h28.894c.92 0 1.456 1.04.92 1.788l-7.48 10.471c-1.07 1.498 0 3.579 1.842 3.579h11.377c.943 0 1.473 1.088.89 1.83L25.947 44.94z";

const STYLE: &str = "\
:root{color-scheme:light dark;--bg:oklch(.985 0 0);--card:oklch(1 0 0);--fg:oklch(.145 0 0);--muted:oklch(.556 0 0);--chip:oklch(.97 0 0);--border:oklch(.922 0 0);--brand:#863bff;--bad:oklch(.577 .245 27.325)}\
@media(prefers-color-scheme:dark){:root{--bg:oklch(.145 0 0);--card:oklch(.205 0 0);--fg:oklch(.985 0 0);--muted:oklch(.708 0 0);--chip:oklch(.269 0 0);--border:oklch(1 0 0/10%);--bad:oklch(.704 .191 22.216)}}\
*{box-sizing:border-box}html,body{height:100%;margin:0}\
body{display:grid;place-items:center;padding:1rem;color:var(--fg);background:radial-gradient(60rem 36rem at 50% -12rem,color-mix(in oklch,var(--brand) 16%,transparent),transparent 65%) no-repeat var(--bg);font:16px/1.5 'Geist Variable',Geist,Inter,system-ui,-apple-system,'Segoe UI',sans-serif;-webkit-font-smoothing:antialiased}\
main{width:100%;max-width:24rem;padding:1.5rem;text-align:center;background:var(--card);border:1px solid var(--border);border-radius:.75rem;box-shadow:0 1px 2px rgb(0 0 0/.06)}\
header{display:flex;align-items:center;justify-content:center;gap:.5rem;font-size:.9375rem;font-weight:600;letter-spacing:-.01em;color:var(--muted)}\
header svg{width:1.125rem;height:auto}\
.glyph{display:grid;place-items:center;width:2.5rem;height:2.5rem;margin:1.5rem auto 1rem;border-radius:999px;color:#fff}\
.done{background:var(--brand)}.failed{background:var(--bad)}\
h1{margin:1.5rem 0 .5rem;font-size:1.25rem;line-height:1.3;font-weight:600;letter-spacing:-.01em}.glyph+h1{margin-top:0}\
p{margin:0;font-size:.9375rem;color:var(--muted)}p+p{margin-top:.5rem}\
code{padding:.1em .4em;font:.875em ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--fg);background:var(--chip);border:1px solid var(--border);border-radius:.375rem}";

/// Renders a complete page. `title` is text; `body` is HTML already.
pub fn page(tone: Tone, title: &str, body: &str) -> String {
    let title = escape(title);
    let glyph = match tone {
        Tone::Done => {
            "<div class=\"glyph done\"><svg viewBox=\"0 0 24 24\" width=\"20\" height=\"20\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><path d=\"M5 12.5l4.5 4.5L19 7.5\"/></svg></div>"
        }
        Tone::Failed => {
            "<div class=\"glyph failed\"><svg viewBox=\"0 0 24 24\" width=\"20\" height=\"20\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.5\" stroke-linecap=\"round\" aria-hidden=\"true\"><path d=\"M7 7l10 10M17 7L7 17\"/></svg></div>"
        }
        Tone::Plain => "",
    };
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>{title} · Warp</title>\
<link rel=\"icon\" href=\"data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 48 46'><path fill='%23863bff' d='{MARK_PATH}'/></svg>\">\
<style>{STYLE}</style></head><body><main>\
<header><svg viewBox=\"0 0 48 46\" aria-hidden=\"true\"><defs><linearGradient id=\"g\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\"><stop offset=\"0\" stop-color=\"#a06bff\"/><stop offset=\".55\" stop-color=\"#7e14ff\"/><stop offset=\"1\" stop-color=\"#47bfff\"/></linearGradient></defs><path fill=\"url(#g)\" d=\"{MARK_PATH}\"/></svg>Warp</header>\
{glyph}<h1>{title}</h1><p>{body}</p></main></body></html>"
    )
}

/// Escapes text for an HTML body or attribute.
pub fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_title_is_escaped_and_the_body_kept() {
        let html = page(Tone::Done, "A <b>", "Run <code>wsh</code>.");
        assert!(html.contains("<title>A &lt;b&gt; · Warp</title>"), "{html}");
        assert!(html.contains("<h1>A &lt;b&gt;</h1>"), "{html}");
        assert!(html.contains("<p>Run <code>wsh</code>.</p>"), "{html}");
    }

    #[test]
    fn the_card_is_centred() {
        let html = page(Tone::Done, "t", "b");
        assert!(html.contains("text-align:center"), "{html}");
        assert!(html.contains("justify-content:center"), "{html}");
        assert!(html.contains("margin:1.5rem auto 1rem"), "{html}");
    }

    #[test]
    fn the_tone_picks_the_glyph() {
        assert!(page(Tone::Done, "t", "b").contains("class=\"glyph done\""));
        assert!(page(Tone::Failed, "t", "b").contains("class=\"glyph failed\""));
        assert!(!page(Tone::Plain, "t", "b").contains("class=\"glyph"));
    }
}
