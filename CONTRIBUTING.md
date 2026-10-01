# Cómo colaborar en SICDA

Repo: `CrisRS89/sicda-opencti` (privado). Plataforma de cyberinteligencia sobre OpenCTI + ciclo de 4 agentes.

Este documento es el contrato de trabajo del equipo. Si algo de acá no te cierra, avisá antes de tocar código.

---

## 1. Reglas de oro

| Regla | Por qué |
|---|---|
| **`main` no se toca directo.** Todo entra por Pull Request. | Si 4 personas commitean a `main`, el día que algo falle no se sabe quién ni por qué. |
| **Una rama = un tema.** Nunca mezcles refactor con feature. | PR chico = revisión rápida = menos conflictos. |
| **Nada de secretos en el repo.** `.env` está en `.gitignore` y no se sube nunca. | Los tokens de OpenCTI dan acceso total a la plataforma. |
| **Nada de archivos generados.** Backups, `.log`, reportes PDF, `volumenes/` van al `.gitignore`. | El repo es código, no un volcado de datos. |
| **Antes de cada cambio largo: `git pull --rebase`** | Traés lo de los demás y evitás conflictos al hacer push. |

---

## 2. Configuración inicial (una sola vez por compañero)

```bash
git clone git@github.com:CrisRS89/sicda-opencti.git
cd sicda-opencti

# Identidad para que GitHub te reconozca en los commits y PRs
git config user.name  "Tu Nombre"
git config user.email "tu@correo.com"

# La clave SSH ya es la que tenés; verificá que ande:
ssh -T git@github.com        # debe responder: Hi <tu-usuario>!
```

Si `ssh -T` no responde, avisá y te ayudamos a crear la clave.

---

## 3. Flujo de trabajo

### 3.1 Crear la rama

```bash
git checkout main
git pull --rebase origin main

git checkout -b feature/validar-ip-siem      # o fix/token-caducado
```

**Nombres de rama** (si no seguís el patrón, la PR se rechaza):

| Prefijo | Para qué | Ejemplo |
|---|---|---|
| `feature/` | funcionalidad nueva | `feature/validar-ip-siem` |
| `fix/` | corrección de algo roto | `fix/token-caducado` |
| `docs/` | solo documentación | `docs/faq-oauth` |
| `refactor/` | reescritura sin cambiar comportamiento | `refactor/agentes-clases` |
| `chore/` | mantenimiento (deps, ignores) | `chore/gitignore-logs` |

En minúsculas, con guiones, sin espacios. Máximo 4 palabras.

### 3.2 Commiteás

```bash
git add sicda/agente_analista.py
git status                    # chequeá qué va a entrar
git commit -m "fix: tolerate IPs privadas en la validación del Explorador"
```

**Formato del mensaje** (Conventional Commits, deja el historial prolijo):

```
<tipo>: <qué hace, en minúscula y en presente>

tipos:  feat | fix | docs | refactor | chore | test | perf
```

Bien: `feat: agrega endpoint de health check al Respondedor`
Mal: `cambios`, `fix cosas`, `wip`, `asdf`

Si el cambio es grande, agregá cuerpo con el **por qué**:

```bash
git commit -F- <<'MSG'
fix: el Analista fallaba con IPs privadas del rango 10.0.0.0/8

El feed interno de la facultad exporta IPs privadas y la validación
STIX las rechazaba, dando error 400 y cortando el ciclo entero.

Se filtran antes de crear el indicador.
MSG
```

### 3.3 Push y Pull Request

```bash
git push -u origin feature/validar-ip-siem
```

GitHub te devuelve un link con el botón **Compare & pull request**. Completalo con la
[plantilla de PR](.github/PULL_REQUEST_TEMPLATE.md).

### 3.4 Revisión y merge

- Otro compañero (o Cris) aprueba.
- Botón **Merge pull request** (el merge commit mantiene el historial de la rama).
- `git checkout main && git pull --rebase origin main && git branch -d feature/validar-ip-siem`

---

## 4. Qué necesita sí o sí aprobación

Estos archivos tocan la instalación, la plataforma o los secretos. **Su PR la revisa Cris**:

- `docker-compose.yml`
- `instalar.sh`, `instalar.ps1`, `instalar_ia_local.sh`
- todo lo que esté en `sicda/`
- `.github/`, `.gitignore`, `.env.sample`

Está declarado en [`.github/CODEOWNERS`](.github/CODEOWNERS).

El resto (docs, scripts propios, notebooks) lo puede aprobar cualquiera del equipo.

---

## 5. Conflictos y merges

Si el pull dice que hay conflictos:

```bash
git pull --rebase origin main
# git te marca el archivo en conflicto: tiene <<<<<<< HEAD y =======
# editás el archivo, quedás con la versión correcta
git add <archivo>
git rebase --continue
git push --force-with-lease      # ojo: REESCRIBE tu rama, nunca uses --force pelado
```

Si se te cierra encima, `git rebase --abort` y volvés al punto de partida.

Si se rompe algo:

```bash
git log --oneline     # identificá el commit culpable
git revert <hash>     # lo da vuelta sin reescribir historia
```

`revert` es el camino seguro en una rama compartida. `reset --hard` solo en ramas personales
nunca compartidas.

---

## 6. Entorno local y secretos

Cada compañero genera **sus propios** tokens de OpenCTI en su máquina. No se comparten por chat ni por Drive.

```bash
cp .env.sample .env
# completar con los valores de tu instalación local
```

Reglas de seguridad (en detalle en `README.md` §11):

- `.env`, `.env.sicda` y `*.env.SECRETO` **nunca** se commitean.
- `sicda/bootstrap_agentes.py` escribe los tokens; corre local, no comitees lo que genera.
- Si un token llega a un commit: **rotalo** de inmediato en la interfaz de OpenCTI
  (`Settings → Service accounts`), no alcanza con borrarlo del historial.

---

## 7. Verificación antes de abrir la PR

```bash
# 1. Sintaxis de los scripts de shell
bash -n instalar.sh instalar_ia_local.sh sicda/*.sh

# 2. Los scripts Python compilan
python3 -m compileall -q sicda/

# 3. Nada de secretos se colaron
git diff origin/main | grep -iE "token|secret|api_key|password"
```

Si tocaste `sicda/`, probá el ciclo completo contra tu instalación (ver `docs/05-OPERACION.md`).

---

## 8. Reportar problemas

Usá **Issues** del repo, no el chat. Un issue lleva: qué pasa, cómo reproducirlo, qué esperabas,
y el log relevante **con los tokens censurados**.

Las capturas van en `docs/img/` (`.jpg` comprimido, nada de PNG pesados — el repo ya tiene 5).

---

## 9. Lista de verificación de la PR

- [ ] La rama sigue el prefijo correcto (`feature/`, `fix/`, `docs/`, `refactor/`, `chore/`)
- [ ] `./instalar.sh` o el ciclo SICDA sigue funcionando (si el cambio lo amerita)
- [ ] `bash -n` y `compileall` pasan limpios
- [ ] La documentación está actualizada si cambió el comportamiento
- [ ] Ningún `.env`, token o log en el diff
- [ ] El mensaje del commit explica el **por qué**, no solo el **qué**
