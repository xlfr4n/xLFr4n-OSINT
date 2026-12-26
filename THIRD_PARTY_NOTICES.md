# THIRD-PARTY NOTICES
## Inventario de componentes externos — xLFr4n / OSINT

**Fecha de revisión:** 26 de diciembre de 2026  
**Rama revisada:** `main`  
**Manifiesto:** `pyproject.toml`

---

# ESPAÑOL

## 1. Dependencias Python

El manifiesto declara:

- Dependencias de ejecución: ninguna (`dependencies = []`).
- Dependencia opcional de desarrollo y pruebas: `pytest >=8,<9`, licencia upstream MIT.

Las dependencias transitivas de pytest se resuelven en el entorno de desarrollo y no se encuentran fijadas por un lockfile de este repositorio. Antes de redistribuir artefactos que las incorporen, conserva los avisos y licencias de las versiones realmente instaladas.

## 2. Acciones de GitHub

Los workflows revisados utilizan:

| Acción | Referencia | Licencia upstream identificada |
|---|---|---|
| `actions/checkout` | `v4` | MIT |
| `actions/setup-python` | `v5` | MIT |
| `actions/upload-artifact` | `v4` | MIT |

Las acciones mantienen sus propios avisos y licencias upstream.

## 3. Proveedores y fuentes externas de OSINT

El propósito del proyecto es consultar fuentes públicas y proveedores externos seleccionables. Según la capacidad y los proveedores habilitados, pueden utilizarse DNS, RDAP/WHOIS, APIs públicas, registros y servicios de terceros.

Los datos y resultados obtenidos no se convierten en propiedad de xLFr4n por ser procesados por la herramienta. Cada fuente mantiene sus derechos, condiciones de acceso, límites de tasa, requisitos de atribución y restricciones de reutilización. Los resultados deben conservar trazabilidad y procedencia.

No se identificó un único proveedor externo que sea obligatorio para todas las funciones del proyecto; consulta la selección de proveedores expuesta por el propio CLI y la documentación de cada integración.

## 4. Recursos gráficos y documentación

El repositorio contiene recursos locales, incluido `src/xlfr4n_osint/web/favicon.svg`. Solo se consideran originales de xLFr4n cuando su autoría y procedencia correspondan al titular. Cualquier icono, logotipo, fuente o recurso externo futuro deberá añadirse a este inventario.

## 5. Corte de la licencia MIT anterior

Este repositorio llegó a publicarse bajo la licencia MIT. Ese otorgamiento **no se revoca** para la instantánea que ya se publicó con MIT, y tampoco se extiende a los commits posteriores.

La última revisión cuyo archivo `LICENSE` es la MIT License es `9ea679881c0e020c4628d23c599242002101a552`, etiquetada `mit-final`. Ese archivo empieza por «MIT License» y «Copyright (c) 2026 xLFr4n». El commit siguiente, `e34289487be3e7bcb4b1dd1808d2f6e1d6a24266`, sustituyó ese texto por la reserva `LicenseRef-xLFr4n-Proprietary`. `main` usa esa reserva.

Quien reutilice código tiene que identificar el commit. El árbol de `mit-final` sigue bajo MIT, con las condiciones de esa licencia, incluidos el aviso de copyright y la ausencia de garantía. El árbol actual no concede una licencia general: hace falta autorización previa y por escrito, como dice `LICENSE`. La MIT de la instantánea antigua no relicencia componentes de terceros que ya tuvieran su propia licencia, y la reserva nueva tampoco los relicencia.

La etiqueta marca el corte. No borra forks, clones ni copias que ya circularan bajo MIT.

## 6. Mantenimiento

Cuando se añada una dependencia de ejecución, proveedor, API, acción CI o recurso externo, actualiza este archivo con versión, procedencia, licencia y condiciones relevantes. No asumas que los resultados de fuentes públicas pueden redistribuirse libremente.

---

# ENGLISH

## 1. Python dependencies

The manifest declares:

- Runtime dependencies: none (`dependencies = []`).
- Optional development and test dependency: `pytest >=8,<9`, upstream MIT license.

Pytest's transitive dependencies are resolved in the development environment and are not pinned by a repository lockfile. Before redistributing artifacts that include them, preserve notices and licenses for the versions actually installed.

## 2. GitHub Actions

The reviewed workflows use:

| Action | Reference | Identified upstream license |
|---|---|---|
| `actions/checkout` | `v4` | MIT |
| `actions/setup-python` | `v5` | MIT |
| `actions/upload-artifact` | `v4` | MIT |

Actions retain their own upstream notices and licenses.

## 3. OSINT providers and external sources

The project is designed to query public sources and selectable external providers. Depending on the capability and enabled providers, it may use DNS, RDAP/WHOIS, public APIs, records and third-party services.

Data and results do not become xLFr4n's property merely because the tool processes them. Each source retains its rights, access terms, rate limits, attribution requirements and reuse restrictions. Results should preserve provenance and traceability.

No single external provider was identified as mandatory for all project features; consult the provider selection exposed by the CLI and the documentation for each integration.

## 4. Graphical assets and documentation

The repository contains local assets, including `src/xlfr4n_osint/web/favicon.svg`. They are treated as xLFr4n originals only where authorship and provenance belong to the rights holder. Any future external icon, logo, font or asset must be added to this inventory.

## 5. Cutoff of the former MIT license

This repository was published under the MIT License. That grant **is not revoked** for the snapshot that was already published under MIT, and it does not extend to later commits.

The last revision whose `LICENSE` file is the MIT License is `9ea679881c0e020c4628d23c599242002101a552`, tagged `mit-final`. That file begins with "MIT License" and "Copyright (c) 2026 xLFr4n". The next commit, `e34289487be3e7bcb4b1dd1808d2f6e1d6a24266`, replaced that text with the `LicenseRef-xLFr4n-Proprietary` reservation. `main` uses that reservation.

Anyone reusing the code has to identify the commit. The `mit-final` tree remains under MIT, with that license's conditions, including the copyright notice and the disclaimer of warranty. The current tree grants no general license: prior written permission is required, as `LICENSE` says. The MIT grant on the old snapshot does not relicense third-party components that already had their own license, and the new reservation does not relicense them either.

The tag marks the cutoff. It does not delete forks, clones or copies that were already circulating under MIT.

## 6. Maintenance

When adding a runtime dependency, provider, API, CI action or external asset, update this file with its version, provenance, license and relevant terms. Do not assume that results from public sources may be freely redistributed.
