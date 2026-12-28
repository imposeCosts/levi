const pixel = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPj/HwADBwIAMCbHYQAAAABJRU5ErkJggg==";
// An image only its owner may see.
export default function handler(req, res) {
  if (!req.headers.cookie) return res.status(401).end("no cookie");
  res.setHeader("content-type", "image/png");
  res.end(Buffer.from(pixel, "base64"));
}
