## Qué cambia

<!-- Una o dos líneas. Si resuelve un issue, escribí "Closes #123". -->

## Por qué

<!-- El problema concreto que motivó el cambio. No la descripción del código: el motivo. -->

## Tipo de cambio

- [ ] Corrección de bug (`fix/`)
- [ ] Funcionalidad nueva (`feature/`)
- [ ] Documentación (`docs/`)
- [ ] Reescritura sin cambio de comportamiento (`refactor/`)
- [ ] Mantenimiento (`chore/`)

## Verificación

<!-- Marcá lo que realmente corriste, no lo que debería haber corrido -->

- [ ] `bash -n instalar.sh instalar_ia_local.sh sicda/*.sh`
- [ ] `python3 -m compileall -q sicda/`
- [ ] Instalador probado end-to-end en máquina limpia
- [ ] Ciclo SICDA completo (4 agentes) ejecutado
- [ ] Probado en Windows (si el cambio afecta `instalar.ps1`)

## Capturas

<!-- Si cambia la interfaz o las salidas: subí el .jpg a docs/img/ y pegá el link.
     Nada de capturas con tokens o datos reales visibles. -->

## Seguridad

- [ ] Ningún `.env`, token, password o API key en el diff
- [ ] Logs y reportes no trackeados (siguen en `.gitignore`)
- [ ] Si hubo rotación de credenciales, lo aclaro acá

## Impacto

<!-- ¿Rompió algo existente? ¿Hay que volver a correr el instalador?
     ¿Cambia la config que ya tenía cada uno en su máquina? -->
