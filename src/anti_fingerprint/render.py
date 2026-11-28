"""Plan edits to the selected Nginx contexts without rewriting existing syntax."""

from collections import defaultdict
import json

from .catalog import UserError


def quote(value):
    return json.dumps(str(value), ensure_ascii=False)


def directive(args):
    return f"{args[0]} " + " ".join(quote(arg) for arg in args[1:]) + ";"


def arguments(nodes, name):
    return [node.args for node in nodes if node.name == name]


def header_context(nodes, inherited, mode):
    choices = arguments(nodes, "add_header_inherit")
    if choices:
        mode = choices[-1][1]
    local = arguments(nodes, "add_header")
    if mode == "merge":
        return local + inherited, local, mode
    if mode == "off":
        return local, local, mode
    return local or inherited, local, mode


def configure(tree, site, rules, directory):
    edits = defaultdict(list)
    artifacts = {}
    scope_entries = tree.directives(site.node.children)
    # The reference wrapper appends response headers, including Server.
    header_lines = [directive(("add_header", name, value, "always")) for name, value in rules.headers]
    js_name = f"af_{site.key}"
    marker_number = 0

    def add(node, lines):
        nonlocal marker_number
        if not lines:
            return
        reference = (node.path, node.start)
        if tree.references[reference] > 1:
            raise UserError(f"A location in {node.path} is shared. Give this site its own location.")
        source = tree.sources[node.path]
        line_start = source.rfind("\n", 0, node.close) + 1
        before_close = source[line_start:node.close]
        inline = bool(before_close.strip())
        indent = "    " if inline else before_close + "    "
        marker_number += 1
        marker = f"anti-fingerprint {site.key} {marker_number}"
        fragment = "\n" if inline else ""
        fragment += f"{indent}# BEGIN {marker}\n"
        fragment += "".join(f"{indent}{line}\n" for line in lines)
        fragment += f"{indent}# END {marker}\n"
        edits[node.path].append((node.close if inline else line_start, fragment))

    if rules.head:
        if any(node.name in ("return", "if", "rewrite") for node in scope_entries):
            raise UserError(
                "HTML filters need a location. Move server-level return, if or rewrite "
                "directives into locations or select a header-only rule."
            )
        js_path = directory / f"{site.key}.js"
        artifacts[js_path] = rules.javascript()

    http = tree.directives(site.http.children)
    http_headers, _, http_mode = header_context(http, [], "on")
    filters = [
        f"js_header_filter {js_name}.headers;",
        f"js_body_filter {js_name}.filter buffer_type=buffer;",
    ]
    backends = (
        ("proxy_pass", "proxy_set_header", "Accept-Encoding"),
        ("fastcgi_pass", "fastcgi_param", "HTTP_ACCEPT_ENCODING"),
        ("uwsgi_pass", "uwsgi_param", "HTTP_ACCEPT_ENCODING"),
        ("scgi_pass", "scgi_param", "HTTP_ACCEPT_ENCODING"),
    )

    def visit(node, entries, inherited, mode, parent_params, inside_location=False):
        effective, local, mode = header_context(entries, inherited, mode)
        at_server = node is site.node
        lines = []
        if header_lines and (at_server or mode == "off" or mode == "on" and local):
            if at_server and mode == "on" and not local:
                lines.extend(directive(args) for args in inherited)
            lines.extend(header_lines)

        effective_params = {}
        if rules.head:
            if any(item.name in ("js_header_filter", "js_body_filter") for item in entries):
                raise UserError(f"An existing njs response filter in {node.path} must be composed manually.")
            if at_server:
                lines.append(f"js_import {js_name} from {quote(js_path)};")
            elif not inside_location:
                lines.extend(filters)
            for handler, param, encoding in backends:
                local_params = arguments(entries, param)
                params = local_params or parent_params.get(param, [])
                effective_params[param] = params
                if not arguments(entries, handler):
                    continue
                configured = [args for args in params if args[1].lower() == encoding.lower()]
                if configured and local_params:
                    if len(configured) != 1 or configured[0][2] != "":
                        raise UserError(f"Set {encoding} to an empty value for {handler} in {node.path}.")
                    continue
                if not local_params:
                    lines.extend(directive(args) for args in params if args not in configured)
                lines.append(directive((param, encoding, "")))
                effective_params[param] = [args for args in params if args not in configured]
                effective_params[param].append((param, encoding, ""))

            if at_server and not any(item.name == "location" and item.args in (
                ("location", "/"), ("location", "^~", "/")
            ) for item in entries):
                lines.extend(["location / {", *(f"    {line}" for line in filters), "}"])

        add(node, lines)
        for child in entries:
            if child.children is not None and child.name in ("location", "if", "limit_except"):
                visit(child, tree.directives(child.children), effective, mode,
                      effective_params, inside_location or not at_server)

    # Attach njs filters to every top-level location. Nginx inherits them into
    # nested locations and conditional contexts unless another handler replaces them.
    visit(site.node, scope_entries, http_headers, http_mode, {
        param: arguments(http, param) for _, param, _ in backends
    })
    updated = {}
    for path, fragments in edits.items():
        text = tree.sources[path]
        for position, fragment in sorted(fragments, reverse=True):
            text = text[:position] + fragment + text[position:]
        updated[path] = text
    return updated, artifacts, {path: [fragment for _, fragment in fragments]
                                for path, fragments in edits.items()}


def without_fragments(source, fragments, path):
    remaining = source
    for fragment in fragments:
        if remaining.count(fragment) != 1:
            raise UserError(f"Managed configuration was edited or moved in {path}. Review it before retrying.")
        remaining = remaining.replace(fragment, "", 1)
    return remaining
