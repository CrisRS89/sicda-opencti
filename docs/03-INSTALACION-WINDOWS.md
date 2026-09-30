# 03 — Instalación en Windows

Guía para **Windows 10 (2004+) o Windows 11** usando **WSL2 + Docker Desktop**. Al final, cómo verificar.

Al final de la guía: el proyecto queda como **una carpeta con archivos normales** (compose + scripts
Python), corriendo en Docker. No se instala nada en el PATH de Windows salvo Docker Desktop.

---

## 1. Requisitos

| Ítem | Mínimo | Nota |
|---|---|---|
| Windows | 10 build 19041 (2004) o superior | Home vale, no hace falta Pro |
| Virtualización | Habilitada en la BIOS (Intel VT-x / AMD-V) | Sin esto WSL2 no arranca |
| RAM | 8 GB libres (16 GB totales recomendados) | Hay que asignarle 8 GB a Docker Desktop |
| Disco | 60 GB libres | Imágenes Docker ≈ 22 GB + grafo en crecimiento |
| WSL2 | Kernel actualizado | `wsl --update` |
| Docker Desktop | Versión actual, backend WSL2 | — |
| Python | 3.10+ (dentro de WSL o en Windows) | Sólo si vas a correr los agentes |

---

## 2. Instalar WSL2

Abrí **PowerShell como Administrador** y ejecutá:

```powershell
wsl --install
```

Esto instala el subsistema, el kernel y por defecto la distro **Ubuntu**. Reiniciá Windows cuando termine.

Después:

```powershell
wsl --update                                   # kernel más reciente
wsl --set-default-version 2                    # que toda distro nueva use WSL2
wsl --status                                   # confirmar "Default Version: 2"
wsl -l -v                                      # ver distros y su versión
```

Si preferís otra distribución (openSUSE, Debian, Fedora):

```powershell
wsl --list --online
wsl --install -d openSUSE-Tumbleweed
```

Cualquiera sirve: el proyecto sólo necesita `bash`, `python3` y el cliente de `docker`.

### Si falla la virtualización

`[=Wsl=] WSL2 is not supported with your current machine configuration` o
`0x80370102` → la virtualización está apagada en la BIOS/UEFI. Entrá al setup del equipo y activá
**Intel Virtualization Technology / SVM Mode**. Sin eso no hay WSL2 ni Docker Desktop.

---

## 3. Instalar Docker Desktop

1. Descargá **Docker Desktop for Windows** e instalalo con **WSL2** como backend
   (en el instalador: *Use WSL 2 instead of Hyper-V*).
2. Abrilo y andá a **Settings → Resources**:
   - **Memory**: asigná **8 GB** (o lo que puedas).
   - **Disk image size**: 60 GB.
3. En **Settings → General** activá **Use the WSL 2 based engine**.
4. En **Settings → Resources → WSL Integration** activá el interruptor de tu distro (Ubuntu).
5. **Apply & Restart**.

Verificá que el daemon responde:

```powershell
docker version
docker run --rm hello-world
```

Y que **WSL** también lo ve:

```bash
# dentro de tu distro WSL (wsl -d Ubuntu)
docker ps
```

> Si `docker` no existe en WSL, es que falta la integración del paso 4. Alternativa: instalá el
> cliente de Docker dentro de la distro (`curl -fsSL https://get.docker.com | sh`) sin daemon, y
> apuntá al socket de Docker Desktop con `DOCKER_HOST=unix:///mnt/wsl/shared-docker/docker.sock`.

---

## 4. Obtener el proyecto

**Clonalo dentro del sistema de archivos de Linux**, no en `/mnt/c`:

```bash
# desde WSL (bash)
cd ~
git clone https://github.com/CrisRS89/sicda-opencti.git
cd ~/sicda-opencti
```

¿Por qué? El filesystem de WSL (`/home`) es mucho más rápido con Docker: los bind mounts desde
`/mnt/c` (NTFS via 9P) son lentos y fallan con permisos raros, y `elasticsearch` se vuelve inestable.

### Si el clon te dejó los `.sh` con fin de línea CRLF

```bash
git config --global core.autocrlf input      # hacelo ANTES de clonar
sudo apt install -y dos2unix                # o: dos2unix sicda/*.sh instalar.sh
```

---

## 5. Instalar

### Opción A — desde WSL (recomendada)

```bash
cd ~/sicda-opencti
chmod +x instalar.sh
./instalar.sh                # agrega: ./instalar.sh --feeds
```

### Opción B — desde PowerShell

```powershell
cd $HOME\sicda-opencti          # o la ruta WSL accessible desde Windows
.\instalar.ps1                 # agrega: .\instalar.ps1 -Feeds
```

Si PowerShell bloquea la ejecución de scripts:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

Ambas formas hacen lo mismo: verifican Docker, generan secretos, levantan el stack, esperan a que
OpenCTI esté *healthy*, crean el venv de Python, crean los 4 agentes con sus tokens e importan las
organizaciones SICDA.

### Opciones

| Linux | Windows | Efecto |
|---|---|---|
| `--puerto 8080` | `-Puerto 8080` | Publica en otro puerto (default 8082) |
| `--feeds` | `-Feeds` | Levanta URLhaus, ThreatFox y CISA KEV |
| `--sin-agentes` | `-SinAgentes` | No crea los agentes todavía |
| `--recalcular-secretos` | `-RecalcularSecretos` | Regenera el `.env` (**borra** la clave de cifrado) |
| `--sin-sysctl` | `-SinSysctl` | No ajusta el kernel |
| `--con-ia-local` | — | Instala Ollama y el modelo (ver §5.1). **Sólo en Linux** |

### 5.1 La IA local en Windows (Ollama)

El ciclo SICDA puede clasificar los ataques con un modelo local en vez de Gemini, así no hace falta
ninguna API key. En Windows se instala a mano, porque el instalador oficial requiere permisos de
administrador y no hay equivalente al flag de Linux:

**1. Instalá Ollama** desde <https://ollama.com/download/OllamaSetup.exe> (o con winget):

```powershell
winget install Ollama.Ollama
```

Se instala como servicio de Windows y la API queda en `http://localhost:11434`. **Cerrá y volvé a
abrir la terminal** para que `ollama` quede en el PATH.

**2. Bajá el modelo que usa el ciclo:**

```powershell
ollama pull qwen2.5:3b
ollama list        # para confirmar
```

**3. Corré el ciclo** desde la carpeta `sicda` (PowerShell):

```powershell
cd sicda
$env:SICDA_LLM = "ollama"
..\.venv\Scripts\python.exe ciclo_sicda_completo.py
```

o en una sola línea:

```powershell
$env:SICDA_LLM="ollama"; .\.venv\Scripts\python.exe sicda\ciclo_sicda_completo.py
```

El script elige solo el modelo más chico que tengas descargado, así que no hace falta pasar nada más.

**Sobre el consumo de memoria:** el modelo entra entero a RAM. Con un 3B necesitás ~6 GB libres para
que no vaya a swap; Docker Desktop consume bastante por su parte, así que si el equipo tiene 8 GB,
usá un modelo más chico (`ollama pull qwen2.5:1.5b`) o dejá el 3B y esperá respuestas más lentas.

> Si en vez de eso instalaste el proyecto **dentro de WSL** y no en Windows nativo, tenés dos Ollamas
> distintos: el de Windows (para PowerShell) y el de WSL (para bash). El de WSL se instala con
> `instalar_ia_local.sh`, que ya figura en el repo.

---

## 6. Instalar a mano (sin script)

Todos los comandos, **desde WSL**, en la carpeta del proyecto:

```bash
# 1. Configuración y secretos
cp .env.sample .env
python3 - <<'EOF'
import uuid, secrets, base64, pathlib
p = pathlib.Path(".env"); t = p.read_text()
t = t.replace("OPENCTI_ADMIN_TOKEN=CambiMe_UUIDv4", f"OPENCTI_ADMIN_TOKEN={uuid.uuid4()}")
t = t.replace("OPENCTI_ENCRYPTION_KEY=CambiMe_Base64Key",
              "OPENCTI_ENCRYPTION_KEY=" + base64.b64encode(secrets.token_bytes(32)).decode())
t = t.replace("OPENCTI_HEALTHCHECK_ACCESS_KEY=cambiame", f"OPENCTI_HEALTHCHECK_ACCESS_KEY={secrets.token_hex(16)}")
t = t.replace("OPENCTI_ADMIN_PASSWORD=cambiame", f"OPENCTI_ADMIN_PASSWORD={secrets.token_hex(8)}")
for k in ("CONNECTOR_URLHAUS_ID", "CONNECTOR_THREATFOX_ID", "CONNECTOR_CISA_KEV_ID"):
    t = t.replace(f"{k}=CambiMe_UUIDv4", f"{k}={uuid.uuid4()}")
p.write_text(t)
EOF
chmod 600 .env

# 2. Stack
docker compose up -d
docker compose ps                 # esperar 3-6 min a que opencti esté (healthy)
docker compose restart connector-mitre connector-opencti

# 3. Python
python3 -m venv .venv
.venv/bin/pip install -U pip
.venv/bin/pip install -r sicda/requirements.txt

# 4. Los 4 agentes + organizaciones
cd sicda
../.venv/bin/python bootstrap_agentes.py --url http://localhost:8082 \
    --docker-env ../.env --bundle sicda_organizaciones_stix21.json
cd ..

# 5. Feeds de CTI (opcional)
bash sicda/agregar_feeds.sh
```

---

## 7. `vm.max_map_count` en Windows

En Linux hay que subirlo a mano; en Windows con Docker Desktop **el kernel de la VM de Docker ya viene
con un valor suficiente** en las versiones actuales. Si aun así Elasticsearch se queja
(`max virtual memory areas vm.max_map_count is too low`), el fix es aplicarlo **dentro de la VM de
Docker**, no en tu distro:

```powershell
wsl -d docker-desktop -- sysctl -w vm.max_map_count=262144
wsl -d docker-desktop -- sysctl vm.max_map_count
```

Si el valor vuelve al original al reiniciar Docker Desktop, repetilo: es una VM efímera, no hay
problema, sólo hay que hacerlo una vez por arranque.

---

## 8. Acceso

- **Desde Windows**: abrí <http://localhost:8082> en Chrome, Edge o Firefox. El puerto publicado en
  `127.0.0.1` se reenvía desde WSL2 al host, así que funciona.
- **Usuario**: `admin@sicda.local` — **Contraseña**: `OPENCTI_ADMIN_PASSWORD` de tu `.env`.

Si el navegador dice que no conecta, probá `http://127.0.0.1:8082` y revisá que el puerto del `.env` sea
el que creés tener.

Para exponerlo a la red, cambiá `ports:` a `"${OPENCTI_PORT}:8080"` en el compose y poné un reverse
proxy con TLS adelante: **no** abras OpenCTI a la LAN sin HTTPS.

---

## 9. Problemas típicos en Windows

| Síntoma | Causa | Solución |
|---|---|---|
| `0x80370102` / "not supported with your current machine configuration" | Virtualización apagada en BIOS | Activá VT-x / SVM en el setup |
| `wsl --install` no instala nada | Versión de Windows vieja o falta de Store | `wsl --update` y reiniciá; en Store buscá "WSL" |
| `docker` no encontrado en WSL | WSL Integration apagada | Docker Desktop → Resources → WSL Integration → activá la distro |
| `docker` no encontrado en PowerShell | PATH de Windows desactualizado | Reiniciá la sesión de PowerShell o Docker Desktop |
| Errores `0xc000007b` o contenedores que no levantan | Recursos insuficivos | Bajá 2 imágenes pesadas en Settings → Resources, o `docker system prune` |
| `elasticsearch` se reinicia solo | Memoria | Subí la asignada en Docker Desktop; verificá `docker stats` |
| `bash: ./instalar.sh: Permission denied` | Se perdió el bit de ejecución | `chmod +x instalar.sh` |
| `bash: instalar.sh: /usr/bin/env^M: bad interpreter` | Los `.sh` llegaron con CRLF | `git config --global core.autocrlf input` y recloná, o `sed -i 's/\r$//' instalar.sh` |
| Montajes lentos o `error while creating mount namespace` | Clonaste en `/mnt/c` | Mové el repo a `~/sicda-opencti` dentro de WSL |
| `sysctl: cannot stat /proc/sys/...` | `sysctl` no existe en Docker Desktop | Normal, no hace falta; ver sección 7 |

---

## 10. Instalar desde PowerShell puro (sin WSL para el proyecto)

También podés correr todo desde PowerShell en Windows, con Docker Desktop y Python para Windows:

```powershell
cd C:\ruta\sicda-opencti
.\instalar.ps1
```

Diferencias: el venv queda en `.venv\Scripts\`, y los scripts bash (`sicda/*.sh`) **no funcionan**: para
backup, restore y feeds usá los equivalentes de PowerShell o `wsl`. Para una instalación de escritorio
normal, la opción con WSL es más cómoda.

---

## 11. Verificación

```powershell
docker compose ps                                 # todo Up (healthy)
curl.exe -s -o NUL -w "%{http_code}" http://localhost:8082/   # 200
```

Y en el navegador: <http://localhost:8082> → login → *Observations → Indicators*. Checklist completo en
[`07-VERIFICACION.md`](07-VERIFICACION.md).
