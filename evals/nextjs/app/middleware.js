import { NextResponse } from "next/server";

export function middleware(request) {
  const { pathname } = request.nextUrl;
  if (pathname === "/admin" && request.cookies.get("session")?.value !== "ok") return NextResponse.redirect(new URL("/login", request.url));
  if (pathname === "/old") return NextResponse.redirect(new URL("/login", request.url));
  if (pathname === "/alias") return NextResponse.rewrite(new URL("/login", request.url));
  if (pathname === "/forwarded") return NextResponse.next({ headers: request.headers });
  return NextResponse.next();
}
export const config = { matcher: ["/admin", "/old", "/alias", "/forwarded"] };
