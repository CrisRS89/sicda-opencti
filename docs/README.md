# Documentación de SICDA/OpenCTI

Índice de la documentación. Para arrancar rápido, mirá el
[`README.md` de la raíz](../README.md); para instalar, andá a
[`02-INSTALACION-LINUX.md`](02-INSTALACION-LINUX.md) o
[`03-INSTALACION-WINDOWS.md`](03-INSTALACION-WINDOWS.md).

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
| — | [`sicda/README.md`](../sicda/README.md) | Referencia rápida de cada script |
| — | [Guía de la interfaz de OpenCTI — SICDA.pdf](Guía%20de%20la%20interfaz%20de%20OpenCTI%20%E2%80%94%20SICDA.pdf) | Recorrido visual por la UI (qué mirar después de correr el ciclo) |
| — | [Restauración del backup SICDA.pdf](Restauración%20del%20backup%20SICDA.pdf) | Procedimiento de respaldo y restauración |

## Ruta de lectura sugerida

1. **Nunca vi el proyecto** → `00-CONCEPTOS.md` → `01-ARQUITECTURA.md` → instalar.
2. **Quiero ponerlo andando ya** → `02` o `03` → `07-VERIFICACION.md`.
3. **Está andando y quiero entender los agentes** → `04-AGENTES.md` → `08-API-Y-TOKENS.md`.
4. **Lo voy a desplegar en otro equipo** → `05-OPERACION.md` §4 y §5.
5. **Algo se rompió** → `06-FAQ-TROUBLESHOOTING.md`.
