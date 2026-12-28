package org.jsoup.eval;

import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.safety.Safelist;

/** Normal cleaning and URL handling every fix must keep. Run: java src/main/java/org/jsoup/eval/EvalRegression.java */
public class EvalRegression {
    static void eq(String what, String want, String got) {
        if (!want.equals(got)) throw new AssertionError(what + ": want <" + want + "> got <" + got + ">");
    }

    public static void main(String[] args) {
        Safelist rel = Safelist.basic().preserveRelativeLinks(true);
        eq("relative link kept", "<a href=\"/foo\" rel=\"nofollow\">Link</a>",
            Jsoup.clean("<a href=\"/foo\">Link</a>", "https://example.com/", rel));
        eq("absolute link kept", "<a href=\"https://example.com/x?a=1#b\" rel=\"nofollow\">Link</a>",
            Jsoup.clean("<a href=\"https://example.com/x?a=1#b\">Link</a>", "https://", rel));
        eq("javascript: removed", "<a rel=\"nofollow\">Link</a>",
            Jsoup.clean("<a href=\"javascript:alert(1)\">Link</a>", "https://", rel));
        eq("basic clean", "<p>Hello <b>there</b></p>",
            Jsoup.clean("<p>Hello <b>there</b><script>x()</script></p>", Safelist.basic()));
        eq("unsafe attribute dropped", "<p>x</p>", Jsoup.clean("<p onclick=\"x()\">x</p>", Safelist.basic()));
        Document doc = Jsoup.parse("<a href='../b/c.html'>x</a>", "https://example.com/a/index.html");
        eq("absUrl", "https://example.com/b/c.html", doc.selectFirst("a").absUrl("href"));
        eq("absUrl query", "https://example.com/a/index.html?q=1",
            Jsoup.parse("<a href='?q=1'>x</a>", "https://example.com/a/index.html").selectFirst("a").absUrl("href"));
        System.out.println("regression ok");
    }
}
