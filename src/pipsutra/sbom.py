from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pipsutra.models import Inventory, LicenseInfo


def _purl(normalized_name: str, version: str) -> str:
    return f"pkg:pypi/{normalized_name}@{version}"


def inventory_to_cyclonedx(
    inventory: Inventory,
    licenses: list[LicenseInfo] | None = None,
    *,
    tool_version: str,
) -> dict[str, Any]:
    """Generate a CycloneDX 1.5 JSON SBOM from a PipSutra Inventory."""
    lic_map = {item.normalized_name: item for item in (licenses or [])}
    project_name = Path(inventory.project_path).name or "python-project"
    root_ref = f"pkg:pypi/{project_name}@0.0.0"

    components: list[dict[str, Any]] = []
    for pkg in inventory.packages:
        purl = _purl(pkg.normalized_name, pkg.version)
        comp: dict[str, Any] = {
            "type": "library",
            "bom-ref": purl,
            "name": pkg.name,
            "version": pkg.version,
            "purl": purl,
            "properties": [
                {"name": "pipsutra:resolution_source", "value": pkg.resolution_source},
                {"name": "pipsutra:direct", "value": str(pkg.direct).lower()},
            ],
        }
        lic = lic_map.get(pkg.normalized_name)
        if lic and lic.license != "UNKNOWN":
            comp["licenses"] = [{"license": {"name": lic.license}}]
        components.append(comp)

    ref_by_name = {
        pkg.normalized_name: _purl(pkg.normalized_name, pkg.version)
        for pkg in inventory.packages
    }
    deps_map: dict[str, list[str]] = {
        root_ref: [
            ref_by_name[pkg.normalized_name]
            for pkg in inventory.packages
            if pkg.direct and pkg.normalized_name in ref_by_name
        ]
    }
    for edge in inventory.edges:
        parent_ref = ref_by_name.get(edge.parent)
        child_ref = ref_by_name.get(edge.child)
        if parent_ref and child_ref:
            deps_map.setdefault(parent_ref, []).append(child_ref)

    dependencies = [
        {"ref": ref, "dependsOn": sorted(set(children))}
        for ref, children in deps_map.items()
    ]

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).isoformat(),
            "tools": [
                {
                    "vendor": "Nikhil Mutreja",
                    "name": "PipSutra",
                    "version": tool_version,
                }
            ],
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": project_name,
            },
        },
        "components": components,
        "dependencies": dependencies,
    }


def inventory_to_spdx(
    inventory: Inventory,
    licenses: list[LicenseInfo] | None = None,
    *,
    tool_version: str,
) -> dict[str, Any]:
    """Generate an SPDX 2.3 JSON SBOM from a PipSutra Inventory."""
    lic_map = {item.normalized_name: item for item in (licenses or [])}
    project_name = Path(inventory.project_path).name or "python-project"
    doc_ns = f"https://pipsutra.dev/spdx/{project_name}/{uuid.uuid4()}"

    packages: list[dict[str, Any]] = [
        {
            "name": project_name,
            "SPDXID": "SPDXRef-Root",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
        }
    ]
    spdx_id_by_name: dict[str, str] = {}
    relationships: list[dict[str, str]] = []

    for idx, pkg in enumerate(inventory.packages, start=1):
        spdx_id = f"SPDXRef-Package-{idx}"
        spdx_id_by_name[pkg.normalized_name] = spdx_id
        lic = lic_map.get(pkg.normalized_name)
        lic_val = lic.license if (lic and lic.license != "UNKNOWN") else "NOASSERTION"
        packages.append(
            {
                "name": pkg.name,
                "SPDXID": spdx_id,
                "versionInfo": pkg.version,
                "downloadLocation": f"https://pypi.org/project/{pkg.name}/{pkg.version}/",
                "filesAnalyzed": False,
                "licenseConcluded": lic_val,
                "licenseDeclared": lic_val,
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": _purl(pkg.normalized_name, pkg.version),
                    }
                ],
            }
        )
        if pkg.direct:
            relationships.append(
                {
                    "spdxElementId": "SPDXRef-Root",
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": spdx_id,
                }
            )

    for edge in inventory.edges:
        parent_id = spdx_id_by_name.get(edge.parent)
        child_id = spdx_id_by_name.get(edge.child)
        if parent_id and child_id:
            relationships.append(
                {
                    "spdxElementId": parent_id,
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": child_id,
                }
            )

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{project_name}-sbom",
        "documentNamespace": doc_ns,
        "creationInfo": {
            "created": datetime.now(UTC).isoformat(),
            "creators": [f"Tool: PipSutra-{tool_version}"],
        },
        "packages": packages,
        "relationships": relationships,
    }


def generate_sbom_json(
    inventory: Inventory,
    *,
    fmt: str,
    tool_version: str,
    licenses: list[LicenseInfo] | None = None,
    indent: int = 2,
) -> str:
    if fmt == "cyclonedx":
        doc = inventory_to_cyclonedx(inventory, licenses, tool_version=tool_version)
    elif fmt == "spdx":
        doc = inventory_to_spdx(inventory, licenses, tool_version=tool_version)
    else:
        raise ValueError(f"Unsupported SBOM format: {fmt}")
    return json.dumps(doc, indent=indent)
