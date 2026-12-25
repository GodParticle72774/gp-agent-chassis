"""Generate distribution files from the runtime tool table without network access."""
import json
from pathlib import Path
import subprocess
from xml.sax.saxutils import escape
from zipfile import ZipFile, ZipInfo

from . import OUTPUT, VERSION
from .billing import METER_CHECKOUT_URL

TEMPLATES = Path(__file__).with_name("templates")


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    text = data if isinstance(data, str) else json.dumps(data, ensure_ascii=False, indent=2)
    path.write_text(text.rstrip() + "\n", encoding="utf8", newline="\n")


def openapi(server):
    product = server.product
    def content(schema):
        return {"application/json": {"schema": schema}}

    paths = {"/mcp": {"post": {"operationId": "mcp", "summary": "Stateless MCP JSON-RPC",
             "requestBody": {"required": True, "content": content({"type": "object"})},
             "responses": {"200": {"description": "JSON-RPC response"}, "202": {"description": "Accepted"}}}}}
    for name, tool in server.tools.items():
        paths["/tools/" + name] = {"post": {
            "operationId": name, "summary": tool["description"],
            "requestBody": {"required": True, "content": content(tool["inputSchema"])},
            "responses": {status: {"description": label, "content": content(OUTPUT)}
                          for status, label in [("200", "Result"), ("400", "Invalid input"),
                                                ("402", "Upgrade required"), ("503", "Billing unavailable")]}}}
    return {"openapi": "3.1.0", "info": {"title": product.title, "version": product.version}, "paths": paths}


DEFAULT_DISCLAIMER = "Deterministic local preflight tools; not legal, tax, or professional advice."
DEFAULT_KEYWORDS = (
    "mcp", "model-context-protocol", "copilot", "vscode",
    "local-first", "offline", "deterministic", "preflight",
)


def _repo_url(product):
    explicit = getattr(product, "repository", None)
    return explicit if explicit else f"https://github.com/GodParticle72774/{product.command}"


def wrapper(product, root):
    name, title, version = product.command, product.title, product.version
    repo = _repo_url(product)
    folder = root / "vscode"
    write(folder / "package.json", {
        "name": name, "version": version, "displayName": title, "publisher": "GodParticle",
        "description": f"Register the local {name} MCP server.", "engines": {"vscode": "^1.102.0"},
        "license": "MIT", "main": "./provider.js", "gpCommand": name, "gpEnvPrefix": product.prefix,
        "keywords": [*DEFAULT_KEYWORDS, name],
        "repository": {"type": "git", "url": repo},
        "activationEvents": ["onMcpServerDefinitionProvider:" + name],
        "contributes": {"mcpServerDefinitionProviders": [{"id": name, "label": title}]}})
    src = (TEMPLATES / "provider.cts").read_text("utf8")
    write(folder / "provider.cts", src)
    code = subprocess.run(["node", "--disable-warning=ExperimentalWarning", "-e",
        "process.stdout.write(require('node:module').stripTypeScriptTypes(require('node:fs').readFileSync(0,'utf8')))"],
        input=src, capture_output=True, text=True, check=True).stdout
    write(folder / "provider.js", "\n".join(line.rstrip() for line in code.splitlines()).strip())
    write(folder / "README.md", f"# {title}\n\nInstall {product.package} {version} on PATH before starting VS Code. "
          f"Run {name} --list to check installation. This provider starts local offline stdio.")
    write(folder / "extension.vsixmanifest", f"""<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011">
<Metadata>
<Identity Language="en-US" Id="{name}" Version="{version}" Publisher="GodParticle"/>
<DisplayName>{escape(title)}</DisplayName><Description>Local MCP provider for {name}</Description>
<GalleryFlags>Public</GalleryFlags>
<Properties><Property Id="Microsoft.VisualStudio.Code.Engine" Value="^1.102.0"/></Properties>
</Metadata>
<Installation><InstallationTarget Id="Microsoft.VisualStudio.Code"/></Installation><Dependencies/>
<Assets>
<Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true"/>
<Asset Type="Microsoft.VisualStudio.Services.Content.Details" Path="extension/README.md" Addressable="true"/>
<Asset Type="Microsoft.VisualStudio.Services.Content.License" Path="extension/LICENSE.txt" Addressable="true"/>
</Assets></PackageManifest>""")
    write(folder / "[Content_Types].xml", '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          + "".join(f'<Default Extension="{ext}" ContentType="{mime}"/>' for ext, mime in [
              ("vsixmanifest", "text/xml"), ("json", "application/json"), ("md", "text/markdown"),
              ("js", "application/javascript"), ("txt", "text/plain")]) + "</Types>")
    with ZipFile(folder / f"{name}-{version}.vsix", "w") as pack:
        for file in ("extension.vsixmanifest", "[Content_Types].xml", "package.json", "provider.js", "README.md"):
            dest = file if file.endswith(("xml", "vsixmanifest")) else "extension/" + file
            pack.writestr(ZipInfo(dest), (folder / file).read_bytes())
        pack.writestr(ZipInfo("extension/LICENSE.txt"), (root / "LICENSE").read_bytes())


def generate(server, root, *, disclaimer=DEFAULT_DISCLAIMER):
    p = server.product
    repo = _repo_url(p)
    description = f"{p.title} deterministic local preflight tools."
    if not (1 <= len(p.title) <= 100):
        raise ValueError(f"server.json title must be 1..100 chars, got {len(p.title)}")
    if not (1 <= len(description) <= 100):
        raise ValueError(f"server.json description must be 1..100 chars, got {len(description)}")
    write(root / "server.json", {
        "$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
        "name": "io.github.GodParticle72774/" + p.command, "title": p.title,
        "description": description, "version": p.version,
        "repository": {"url": repo, "source": "github"},
        "packages": [{"registryType": "pypi", "identifier": p.package, "version": p.version,
                      "runtimeHint": "uvx", "transport": {"type": "stdio"}}]})
    write(root / ".github/workflows/mcp-publisher.yml", (TEMPLATES / "publish.yml").read_text("utf8"))
    write(root / "openapi.json", openapi(server))
    write(root / ".actor/actor.json", {"actorSpecification": 1, "name": p.command, "title": p.title,
          "version": ".".join(p.version.split(".")[:2]), "actorPermissionLevel": "LIMITED_PERMISSIONS",
          "usesStandbyMode": True, "webServerMcpPath": "/mcp",
          "webServerSchema": "../openapi.json", "dockerfile": "./Dockerfile"})
    write(root / ".actor/Dockerfile", f"""FROM python:3.12-slim
RUN python -m pip install --no-cache-dir --only-binary=:all: {p.package}=={p.version}
USER 65534
CMD ["{p.command}", "--transport", "http", "--host", "0.0.0.0", "--online"]""")
    intro = [f"# {p.title}", "", f"MCP {VERSION} · {p.command} · {disclaimer}"]
    if p.checkout:
        intro.append(f"Product: {p.checkout}")
    intro += [f"Universal Credits: {METER_CHECKOUT_URL}", "", "## Tools"]
    for full in (False, True):
        lines = intro.copy()
        for name, tool in server.tools.items():
            lines.append(f"- {name} — {tool['description']}")
            if full:
                lines += ["", "~~~json", json.dumps(tool["inputSchema"], sort_keys=True), "~~~", ""]
        write(root / ("llms-full.txt" if full else "llms.txt"), "\n".join(lines))
    wrapper(p, root)
