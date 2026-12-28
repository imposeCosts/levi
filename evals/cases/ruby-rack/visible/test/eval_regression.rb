# Normal cookie and query handling every fix must keep.
require "rack"
require "rack/utils"

def eq(what, want, got)
  raise "#{what}: want #{want.inspect}, got #{got.inspect}" unless want == got
end

U = Rack::Utils
eq "simple", { "foo" => "bar" }, U.parse_cookies_header("foo=bar")
eq "several", { "a" => "1", "b" => "2", "c" => "3" }, U.parse_cookies_header("a=1; b=2;c=3")
eq "value unescaped", { "msg" => "hello world&x" }, U.parse_cookies_header("msg=hello%20world%26x")
eq "first value wins", { "foo" => "bar" }, U.parse_cookies_header("foo=bar; foo=baz")
eq "empty", {}, U.parse_cookies_header("")
eq "nil", {}, U.parse_cookies_header(nil)
eq "prefixed cookie", { "__Host-id" => "good" }, U.parse_cookies_header("__Host-id=good")
eq "query", { "a" => "1", "b" => ["2", "3"] }, U.parse_query("a=1&b=2&b=3")
eq "nested query", { "user" => { "name" => "x y" } }, U.parse_nested_query("user[name]=x+y")
env = { "HTTP_COOKIE" => "sid=abc%3D; theme=dark" }
eq "request cookies", { "sid" => "abc=", "theme" => "dark" }, U.parse_cookies(env)
puts "regression ok"
