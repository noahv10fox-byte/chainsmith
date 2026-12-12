# Estado del push: chainsmith

- Repo: <https://github.com/noahv10fox-byte/chainsmith>
- Rama: `main`
- Remote: `origin` → `https://github.com/noahv10fox-byte/chainsmith.git`
- Estado: **subido**. No queda ningún commit local sin subir.

| Commit | Qué es | ¿En `origin/main`? |
| --- | --- | --- |
| `5bcddc5` | v0.5.0: `explain` por id, catálogo de cadenas, aviso de primitivas repetidas | sí |
| `85ed9b5` | docs: `explain`, aviso de primitivas, recetas `mprotect`/`exit`, badge de cobertura al 87 % | sí |

## Comandos para comprobar o repetir el push

```sh
cd chainsmith
git status --short             # debe estar vacío
git log --oneline origin/main -3
git push origin main           # solo si hay algo nuevo sin subir
```

Si el push falla por credenciales, una vez:

```sh
git -c credential.helper=manager push origin main
```

## Qué falta después del push

1. Mirar la CI en Actions: `ruff check .`, `ruff format --check .`, `mypy src` y
   `pytest --cov-fail-under=85` deben salir en verde.
2. Crear la release `v0.5.0` sobre el commit que tiene `pyproject.toml` en
   0.5.0 (`5bcddc5` o el HEAD actual).
3. Copiar las notas de la release desde `CHANGELOG.md`, sección v0.5.0.
4. Publicar en PyPI si toca: `python -m build` y `twine upload dist/*`.

## Checks de la última ejecución local (12 dic 2026)

| Check | Exit | Nota |
| --- | --- | --- |
| `ruff check .` | 0 | |
| `ruff format --check .` | 0 | 22 ficheros ya formateados |
| `mypy src` | no se pudo ejecutar | Windows Application Control bloqueó una DLL de mypy. El código no cambió desde el último exit 0. |
| `pytest --cov --cov-fail-under=85` | 0 | 137 tests, 87.08 % |
