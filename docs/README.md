# Documentación de SICDA/OpenCTI

Índice de la documentación. Para arrancar rápido, mirá el
[`README.md` de la raíz](../README.md); para instalar, andá a
[`02-INSTALACION-LINUX.md`](02-INSTALACION-LINUX.md) o
[`03-INSTALACION-WINDOWS.md`](03-INSTALACION-WINDOWS.md). Para correr el ciclo sin API keys, está
[`../instalar_ia_local.sh`](../instalar_ia_local.sh) (instala Ollama y el modelo, sin sudo).

| # | Documento | Para qué lo leés |
|---|---|---|
| 00 | [Conceptos](00-CONCEPTOS.md) | Qué es CTI, IoC, STIX 2.1, el grafo de conocimiento, por qué 4 agentes. **Empezá acá si no conocés el tema.** |
| 01 | [Arquitectura](01-ARQUITECTURA.md) | Diagrama completo, los 19 contenedores, conexiones, puertos, volúmenes, cómo actualizar de versión |
| 02 | [Instalación en Linux](02-INSTALACION-LINUX.md) | Paso a paso por distribución, con script y a mano, y qué revisar si falla |
| 03 | [Instalación en Windows](03-INSTALACION-WINDOWS.md) | WSL2 + Docker Desktop, PowerShell, y los problemas típicos de Windows |
| 04 | [Agentes](04-AGENTES.md) | Qué hace cada uno de los 4 agentes y de las herramientas, con sus variables |
| 05 | [Operación](05-OPERACION.md) | Arranque, parada, feeds, backup, restauración, actualización, seguridad |
| 06 | [FAQ / Troubleshooting](06-FAQ-TROUBLESHOOTING.md) | Errores reales con su solución exacta |
| 07 | [Verificación](07-VERIFICACION.md) | Checklist para saber que la instalación quedó bien |
| 08 | [API y tokens](08-API-Y-TOKENS.md) | GraphQL, `pycti`, gestión de tokens, consultas útiles, cómo escribir tu propio agente |
| 09 | [Monitor web / deep / dark](09-MONITOR-DARKWEB.md) | Agente que 3 veces por día busca menciones a las FF.AA., deduce TTP de ATT&CK y avisa por Telegram |
| — | [`sicda/README.md`](../sicda/README.md) | Referencia rápida de cada script |

> Los dos PDF que tenía el proyecto (*Guía de la interfaz de OpenCTI — SICDA* y *Restauración del
> backup SICDA*) no están en el repositorio: hay que pedirlos a quien los generó. Para lo mismo que
> cubrían están [`05-OPERACION.md`](05-OPERACION.md) §6 (backup y restauración) y las capturas del §5 de
> este archivo.

## Ruta de lectura sugerida

1. **Nunca vi el proyecto** → `00-CONCEPTOS.md` → `01-ARQUITECTURA.md` → instalar.
2. **Quiero ponerlo andando ya** → `02` o `03` → `07-VERIFICACION.md`.
3. **Está andando y quiero entender los agentes** → `04-AGENTES.md` → `08-API-Y-TOKENS.md`.
4. **Lo voy a desplegar en otro equipo** → `05-OPERACION.md` §4 y §5.
5. **Algo se rompió** → `06-FAQ-TROUBLESHOOTING.md`.
6. **Quiero ver cómo se ve** → §5 (capturas de pantalla).


## 5. Capturas de pantalla

### 5.1 Cuadro de mando

![Cuadro de mando de OpenCTI con los informes SICDA creados](img/01-cuadro-de-mando.jpg)

El dashboard muestra los últimos informes generados por los agentes SICDA.

### 5.2 Informe generado por el ciclo SICDA

![Informe STIX 2.1 generado por el Agente Analista](img/02-informe-sicda.jpg)

Informe STIX 2.1 con resumen ejecutivo, clasificación de amenaza, IoC, fundamentación de IA (Ollama) y
trazabilidad entre objetos.

### 5.3 Grafo de conocimiento

![Grafo de conocimiento del informe](img/03-grafo-conocimiento.jpg)

Cada informe se puede ver como grafo: qué indicador contiene, a qué organización apunta y con qué
relación (`related-to`) está enlazado. Esta es la ventaja de usar OpenCTI y no una base de datos plana:
las relaciones son objetos de primera clase.

### 5.4 Indicador STIX

![Ficha del indicador STIX](img/04-indicador-stix.jpg)

Ficha de un indicador creado por el Agente Explorador, con su patrón STIX, la organización afectada y el
historial de cambios.

### 5.5 Informes del ciclo

![Lista de informes](img/05-lista-informes.jpg)

Todos los informes del ciclo, con su autor (Agente Analista SICDA) y fecha.

---

> Las capturas son de una instalación real con los tres feeds de CTI cargados (15.604 indicadores).
> Para regenerarlas: logueate en `http://localhost:8082` y navegá las mismas vistas.

