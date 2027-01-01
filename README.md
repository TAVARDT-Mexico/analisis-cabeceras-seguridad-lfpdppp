<p align="center">
  <a href="https://ag.tavardt.com/mx/">
    <img src="https://ag.tavardt.com/assets/img/tavardt-banner.png" alt="TAVARDT" width="1024" />
  </a>
</p>

# Auditor de Cabeceras HTTP & LFPDPPP Art. 19

[![CI](https://github.com/TAVARDT-Mexico/analisis-cabeceras-seguridad-lfpdppp/actions/workflows/ci.yml/badge.svg)](https://github.com/TAVARDT-Mexico/analisis-cabeceras-seguridad-lfpdppp/actions/workflows/ci.yml)
[![TAVARDT Diagnóstico Web](https://img.shields.io/badge/TAVARDT-Diagn%C3%B3stico%20Web-1e00ff.svg)](https://tools.tavardt.com/mx/analisis-cabeceras-seguridad/)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

LFPDPPP (Art. 19: medidas de seguridad técnicas, administrativas y físicas) y su Reglamento para aplicaciones web en México

***

## 1. Alcance Técnico y Normativo

* **Strict-Transport-Security (HSTS)** (`max-age >= 15552000s`)
* **Content-Security-Policy (CSP)**
* **Protección Anti-Clickjacking (X-Frame-Options / frame-ancestors)**
* **X-Content-Type-Options (nosniff)**
* **Referrer-Policy**
* **Permissions-Policy**
* **Ocultación de Versión de Servidor (Server / X-Powered-By)**

***

## 2. Uso Rápido (CLI Sin Dependencias)

```bash
python scanner.py https://su-sitio.com.mx
python scanner.py https://su-sitio.com.mx --markdown --strict
```

```text
==============================================================
  TAVARDT: Auditor HTTP de Seguridad & LFPDPPP Art. 19
==============================================================
  Objetivo: https://su-sitio.com.mx
  Puntuación:  [####################] 100/100 (Nota A+)
  Estado: CONFORME (>= 80)
==============================================================
```

***

## 3. Automatización en GitHub Actions (CI/CD)

```yaml
name: HTTP Security Audit
on: [push, pull_request]

jobs:
  http-security:
    runs-on: ubuntu-latest
    steps:
      - uses: TAVARDT-Mexico/analisis-cabeceras-seguridad-lfpdppp@v1
        with:
          target: https://su-sitio.com.mx
          strict: "true"
          format: "markdown"
```

***

## 4. Pruebas Automatizadas

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

***

## 5. Preguntas Frecuentes (FAQ Legal y Técnico)

### 1. ¿Cómo apoyan las cabeceras HTTP al Art. 19 de la LFPDPPP?

El Art. 19 obliga a implementar medidas de seguridad técnicas contra daño, pérdida, alteración o acceso no autorizado. HSTS, CSP y `Referrer-Policy` protegen sesiones y datos en tránsito.

### 2. ¿Por qué se revisa la exposición de `Server` y `X-Powered-By`?

Publicar versiones exactas de Apache, NGINX o PHP facilita ataques dirigidos a CVEs conocidos.

### 3. ¿Es válido usar `CSP frame-ancestors` en lugar de `X-Frame-Options`?

Sí. El escáner acepta ambas opciones para validar la defensa contra clickjacking.

### 4. ¿Qué `max-age` mínimo se recomienda para HSTS en México?

Al menos `15552000` segundos (6 meses), siendo óptimo `31536000` (1 año).

### 5. ¿Cómo integrar este escáner en flujos CI/CD?

Use la GitHub Action con `strict: "true"` para detener despliegues cuya puntuación sea inferior a 80/100.

***

## Enlaces Útiles

* **Analizador Web Gratuito:** https://tools.tavardt.com/mx/analisis-cabeceras-seguridad/
* **Portal Corporativo:** https://su-sitio.com.mx
* **Contacto Técnico:** https://ag.tavardt.com/mx/contacto/

***

## Licencia

Distribuido bajo la Licencia MIT. Consulte [LICENSE](LICENSE).

© 2027 TAVARDT. Todos los derechos reservados.
