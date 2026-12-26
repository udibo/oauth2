"""Print a proposed Rust BFF migration for one source file to stdout.

Install tree-sitter==0.27.0 and tree-sitter-rust==0.24.2. Only use on modules
where the six unqualified names refer to udibo_oauth2 BFF types. Check the
diff before applying. Run rustfmt and cargo test afterwards. Inspect aliases,
patterns, macros, const contexts, comments and non-default struct updates manually.
"""
import sys
from pathlib import Path

import tree_sitter_rust
from tree_sitter import Language, Parser

TYPES = {b"BffPaths", b"BffCookieOptions", b"CookieOptions", b"CsrfOptions",
         b"BackchannelLogout", b"RotatedCookieGrace"}


def rewrite(node):
    if node.type == "struct_expression":
        name = node.child_by_field_name("name").text
        if name in TYPES:
            parent = node.parent
            while parent:
                if parent.type in ("const_item", "const_block", "static_item") or (
                        parent.type == "function_item" and any(
                            ch.type == "function_modifiers" and b"const" in ch.text
                            for ch in parent.children)):
                    print(f"Review constant at line {node.start_point.row + 1}", file=sys.stderr)
                    return node.text
                parent = parent.parent
            default = name + b"::default()"
            result = default
            if b"//" in node.text or b"/*" in node.text or b"#[" in node.text:
                print(f"Review {name.decode()} at line {node.start_point.row + 1}", file=sys.stderr)
                return node.text
            fields = node.child_by_field_name("body").named_children
            for field in fields:
                if field.type == "base_field_initializer" and field.text in (
                        b".." + default, b"..Default::default()"):
                    continue
                if field.type == "field_initializer":
                    key = field.child_by_field_name("field").text
                    value = rewrite(field.child_by_field_name("value"))
                elif field.type == "shorthand_field_initializer":
                    key = value = field.text
                else:
                    print(f"Review {name.decode()} at line {node.start_point.row + 1}", file=sys.stderr)
                    return node.text
                result += b".with_" + key.removeprefix(b"r#") + b"(" + value + b")"
            return result
    data = node.text
    for child in reversed(node.named_children):
        start = child.start_byte - node.start_byte
        end = child.end_byte - node.start_byte
        data = data[:start] + rewrite(child) + data[end:]
    return data


def migrate(data):
    root = Parser(Language(tree_sitter_rust.language())).parse(data).root_node
    if root.has_error:
        raise ValueError("Cannot parse source file")
    return data[:root.start_byte] + rewrite(root) + data[root.end_byte:]


if __name__ == "__main__":
    sys.stdout.buffer.write(migrate(Path(sys.argv[1]).read_bytes()))
