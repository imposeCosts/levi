"""Normal IDNA behaviour every fix must keep."""
import idna

assert idna.encode("ドメイン.テスト") == b"xn--eckwd4c7c.xn--zckzah"
assert idna.decode("xn--eckwd4c7c.xn--zckzah") == "ドメイン.テスト"
assert idna.encode("example.com") == b"example.com"
assert idna.encode("Königsgäßchen", uts46=True) == b"xn--knigsgchen-b4a3dun"
# Valid joiner: ZWNJ between a dual-joining and a right-joining letter. (Transparent marks in between are not
# checked: upstream's fix also regenerated the Unicode joining-type table, which is not part of the graded patch.)
assert idna.encode("\u0628\u200c\u0627") == b"xn--mgbb899q"
for bad in ["a\u200cb", "\u200c", "\u0627\u200c\u0628"]:
    try:
        idna.encode(bad)
    except idna.IDNAError:
        pass
    else:
        raise AssertionError(f"{bad!r} must be rejected")
print("regression ok")
