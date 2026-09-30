# 02 — Instalación en Linux

Guía paso a paso para openSUSE (Tumbleweed/Leap), Ubuntu, Debian, Fedora y Arch. Al final, cómo verificar.

Tiempo: **5–10 minutos** de descarga + **3–6 minutos** de arranque del stack.
Espacio: ~22 GB de imágenes Docker + los volúmenes. RAM: 8 GB libres como mínimo.

---

## 1. Elegir una de las dos formas

| Forma | Cuándo |
|---|---|
| **Automática** — `./instalar.sh` | Quiero la plataforma andando ya, sin leer nada |
| **Manual** — los comandos de este documento | Quiero entender cada paso, o estoy integrándolo en un script propio / en una máquina con particularidades |

Ambas producen exactamente el mismo resultado.

---

## 2. Prerrequisitos

### 2.1 Docker Engine + Compose v2

**openSUSE** (zypper):

```bash
sudo zypper install docker docker-compose
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"     # deslogueate y volvé a entrar
```

**Ubuntu / Debian**:

```bash
sudo apt update && sudo apt install -y docker.io docker-compose-v2
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
```

**Fedora**:

```bash
sudo dnf install -y docker docker-compose
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
```

**Arch**:

```bash
sudo pacman -S docker docker-compose
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
```

Verificar (debe decir **v2** para compose):

```bash
docker --version
docker compose version
docker run --rm hello-world
```

### 2.2 Elasticsearch: límite de memoria virtual

Elasticsearch mapea memoria en disco y necesita `vm.max_map_count >= 262144`. Sin esto, el contenedor
repite `max virtual memory areas vm.max_map_count [65530] is too low` y muere.

```bash
sudo sysctl -w vm.max_map_count=262144          # temporal
echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-opencti.conf   # permanente
sysctl vm.max_map_count
```

> En zsh, `sysctl` puede no estar en el PATH: usá `sudo sysctl`.

### 2.3 Python 3.10 o superior

```bash
python3 --version
sudo zypper install python3 python3-pip      # o apt/dnf/pacman según tu distro
```

### 2.4 Recursos libres

```bash
free -h
df -h .
```

Si tenés menos de 8 GB libres, cerrá lo que puedas: Elasticsearch es el que más come (2–3 GB al indexar).
Para una máquina de 16 GB, asigná `ELASTIC_MEMORY_SIZE=2G` (ya es el valor de `.env.sample`).

---

## 3. Forma A — instalación automática

```bash
git clone https://github.com/CrisRS89/sicda-opencti.git
cd sicda-opencti
chmod +x instalar.sh          # por si el clon lo perdió
./instalar.sh

### Con IA local (sin API keys)

Si querés que el ciclo de agentes pueda clasificar los ataques con un modelo local en vez de Gemini,
agregá el flag:

```bash
./instalar.sh --con-ia-local
```

Descarga ~1,4 GB de Ollama (con las librerías de GPU), verifica su SHA- contra el digest oficial de
GitHub, crea un servicio `systemd --user` y baja `qwen2.5:3b` (1,9 GB). **No pide sudo.** Si ya tenés
Ollama instalado, lo reutiliza sin tocarlo.

Después:

```bash
cd sicda
SICDA_LLM=ollama ../.venv/bin/python ciclo_sicda_completo.py
```

Se puede correr por separado, en cualquier momento, sobre una plataforma ya instalada:

```bash
./instalar_ia_local.sh                  # idempotente
./instalar_ia_local.sh --modelo qwen2.5:7b-instruct-q4_k_m
./instalar_ia_local.sh --sin-modelo     # sólo instala Ollama
```

**Ojo con la RAM:** el modelo se descarga entero a memoria. Con un 3B necesitás ~6 GB libres para que no
vaya a swap; con un 7B, ~5 GB. Medido en un equipo de 15 GB: 3B = 16–23 s por log, 7B = 160 s.

**Trampa:** los modelos quedan en `<prefijo>/models`, no en `~/.ollama`. Si hacés `ollama pull` a mano
sin exportar `OLLAMA_MODELS`, la descarga va a `~/.ollama` y el servicio no la ve nunca.
```

Qué hace, en orden:

1. Verifica Docker, Compose v2, Python 3.10+, `curl` y memoria disponible; avisa si falta algo.
2. Ajusta y persiste `vm.max_map_count=262144` (pide `sudo`).
3. Crea `.env` desde `.env.sample` si no existe y **genera los secretos**: token admin (UUID), clave de
   cifrado (base64 de 32 bytes), clave del healthcheck, contraseña del admin, IDs de los 3 feeds.
   Si `.env` ya existe **no lo toca**.
4. `docker compose up -d` y espera hasta 12 minutos a que `opencti` esté *healthy*.
5. Aplica el reinicio de workaround de los conectores con cuenta de servicio automática
   (`connector-mitre`, `connector-opencti`) — ver [FAQ](06-FAQ-TROUBLESHOOTING.md#el-conector-mitre-no-carga-nada-0-attack-patterns).
6. Crea `.venv` e instala `sicda/requirements.txt` (`pycti`, `google-genai`, `pydantic`, `requests`, `fpdf2`).
7. Corre `sicda/bootstrap_agentes.py`: **crea los 4 agentes, emite sus tokens** en `sicda/.env.sicda` e
   importa el bundle de organizaciones SICDA.
8. Si le pasás `--feeds`, levanta también los 3 conectores de CTI real.
9. Imprime un resumen con URL, puerto, usuario, contraseña y los siguientes pasos.

Opciones:

| Opción | Efecto |
|---|---|
| `--puerto 8080` | Publica en otro puerto (default: 8082) |
| `--feeds` | Levanta URLhaus, ThreatFox y CISA KEV |
| `--sin-agentes` | No corre `bootstrap_agentes.py` (dejá los tokens para después) |
| `--recalcular-secretos` | Regenera el `.env` desde cero (**borra** la clave de cifrado: no lo uses si ya tenés datos) |
| `--sin-sysctl` | No intenta tocar `vm.max_map_count` (útil en contenedores o donde no hay sudo) |

El script es **idempotente**: podés volver a correrlo sin romper nada.

---

## 4. Forma B — instalación manual, paso a paso

### Paso 1 — Clonar

```bash
git clone https://github.com/CrisRS89/sicda-opencti.git
cd sicda-opencti
```

### Paso 2 — Crear el `.env` y generar los secretos

```bash
cp .env.sample .env
```

Generá los secretos que quedaron como `cambiame` / `CambiMe_*`:

```bash
# Token admin del API (UUID v4)
echo "OPENCTI_ADMIN_TOKEN=$(python3 -c 'import uuid; print(uuid.uuid4())')"
# Clave de cifrado de la plataforma: base64 de 32 bytes
echo "OPENCTI_ENCRYPTION_KEY=$(openssl rand -base64 32)"
# Clave del healthcheck
echo "OPENCTI_HEALTHCHECK_ACCESS_KEY=$(openssl rand -hex 16)"
# IDs de los 3 feeds de CTI
for i in 1 2 3; do python3 -c 'import uuid; print(uuid.uuid4())'; done
```

Pegalos en `.env` reemplazando los valores, y **elegí una contraseña real** para
`OPENCTI_ADMIN_PASSWORD`. Después:

```bash
chmod 600 .env
```

Ojo: `OPENCTI_ENCRYPTION_KEY` cifra los secretos dentro de la base. Si la cambiás en una instalación
que ya tiene datos, OpenCTI no puede descifrar lo que ya está guardado.

### Paso 3 — Ajustar el puerto (opcional)

En `.env`, `OPENCTI_PORT=8082`. Si tu máquina ya tiene algo en ese puerto, poné otro (8083, 8085…).
Si lo cambiás, más abajo hay que cambiar también `OPENCTI_URL` en `sicda/.env.sicda`.

### Paso 4 — Levantar el stack

```bash
docker compose up -d
docker compose ps
```

`opencti` tarda 3–6 minutos en el primer arranque. Mirá el log si parece colgado:

```bash
docker compose logs -f opencti
```

### Paso 5 — Reiniciar los conectores con cuenta automática

Sólo la primera vez, por un bug de `pycti` en esta versión:

```bash
docker compose restart connector-mitre connector-opencti
```

### Paso 6 — Dependencias de Python

```bash
python3 -m venv .venv
.venv/bin/pip install -U pip
.venv/bin/pip install -r sicda/requirements.txt
```

(Equivalente a `pycti==7.260928.1`, `google-genai`, `pydantic`, `requests`, `fpdf2`.)

### Paso 7 — Crear los 4 agentes y sus tokens

```bash
cp sicda/.env.sicda.example sicda/.env.sicda    # opcional: lo completa bootstrap
cd sicda
../.venv/bin/python bootstrap_agentes.py \
    --url http://localhost:8082 \
    --docker-env ../.env \
    --bundle sicda_organizaciones_stix21.json
cd ..
chmod 600 sicda/.env.sicda
```

Salida esperada:

```
[+] Conectado como admin.
[+] Bundle STIX importado: 8 organizaciones
[+] Agente 'explorador' creado (grupo Connectors)
    token: 9f2c...
[+] .env.sicda escrito
```

### Paso 8 — Feeds de CTI real (opcional pero recomendado)

```bash
bash sicda/agregar_feeds.sh
```

Agrega **CISA KEV**, **ThreatFox** y **URLhaus**. En la UI: *Data → Ingestion → Connectors*;
en 10–20 minutos el grafo se llena de IoC reales.

### Paso 9 — Correr el ciclo por primera vez

```bash
cd sicda
../.venv/bin/python agente_explorador.py
../.venv/bin/python agente_validador.py
../.venv/bin/python agente_analista.py
../.venv/bin/python agente_respondedor.py
```

---

## 5. Instalar sin Docker

No hay modo alternativo. OpenCTI requiere Elasticsearch, Redis, RabbitMQ y un almacén S3: el proyecto
sólo puede correr sobre Docker Compose. Si no podés usar Docker, la alternativa es un servicio administrado
(OpenCTI Cloud o una instalación server-side propia), y ahí la capa SICDA se conecta igual por GraphQL
usando sólo `pycti`.

---

## 6. Instalación en un servidor remoto (opcional)

Si querés que la plataforma se vea desde otra máquina de la red:

1. En `docker-compose.yml`, cambiá la línea de `ports:` de `"127.0.0.1:${OPENCTI_PORT}:8080"` a
   `"${OPENCTI_PORT}:8080"`.
2. Abrí el puerto en el firewall: `sudo firewall-cmd --add-port=8082/tcp` (Fedora/openSUSE) o
   `sudo ufw allow 8082/tcp` (Ubuntu/Debian).
3. **Poné HTTPS adelante** con un reverse proxy (nginx, Caddy) y cambiá `OPENCTI_EXTERNAL_SCHEME=https`
   y `OPENCTI_HOST=<tu-dominio-o-ip>` en `.env`.
4. Cambiá la contraseña de `admin@sicda.local` desde la UI.
5. Actualizá `OPENCTI_URL` en `sicda/.env.sicda` para que apunte a la URL pública.

---

## 7. Verificación rápida

```bash
docker compose ps                                    # todos "Up (healthy)"
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8082/    # 200
cd sicda && ../.venv/bin/python agente_explorador.py && cd ..     # crea el IoC
```

Checklist completo (incluye la UI y la consulta GraphQL) en
[`07-VERIFICACION.md`](07-VERIFICACION.md).

---

## 8. Problemas frecuentes durante la instalación

| Síntoma | Solución |
|---|---|
| `permission denied while trying to connect to the Docker daemon` | No estás en el grupo `docker`: `sudo usermod -aG docker $USER` y **volvé a loguearte** |
| `max virtual memory areas vm.max_map_count [65530] is too low` | Paso 2.2 mal hecho: `sudo sysctl -w vm.max_map_count=262144` |
| `opencti` reinicia en loop | Casi siempre es RAM: mirá `docker compose logs opencti \| grep -i "heap\|memory"`, subí la swap o bajá `ELASTIC_MEMORY_SIZE` |
| `Exit 1` en el worker | El token admin no es válido: revisá que `OPENCTI_ADMIN_TOKEN` en `.env` no tenga comillas ni espacios |
| La UI responde 401 | `OPENCTI_ADMIN_PASSWORD` del `.env` ≠ la que se inicializó la primera vez. Si te olvidaste, `bash sicda/reset_sicda.sh .` (borra todo) |
| Los agentes `[Connection refused]` | `OPENCTI_URL` en `sicda/.env.sicda` apunta al puerto equivocado |
| `no space left on device` | `docker system prune -a --volumes` (**borra volúmenes**: perdés el grafo) |
| `connect-mitre` en 0 attack patterns | `docker compose restart connector-mitre` (workaround del primer arranque) |

Más casos: [`06-FAQ-TROUBLESHOOTING.md`](06-FAQ-TROUBLESHOOTING.md).
