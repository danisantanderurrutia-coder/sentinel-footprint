# Contrato de API: Sentinel // Jaguar Autonomous Operator

Este documento define la especificación formal del contrato de integración entre el **Jaguar Operator** (`01_jarvis_operator`) y el motor de ciberseguridad **Sentinel** (`02_seguridad_sentinel`).

---

## 1. Arquitectura y Puertos

- **Motor Sentinel (FastAPI / Uvicorn)**: `http://127.0.0.1:8765`
- **Jarvis Gateway / Hub (Express)**: `http://127.0.0.1:4000/api/sentinel/...`
- **Jaguar Operator**: `http://127.0.0.1:3000`

---

## 2. Endpoints del Contrato

### 2.1 Auditoría Web y Detección de Parches
- **Endpoint**: `POST /api/audit-web`
- **Frecuencia Recomendada (Cron)**: Diario (`0 4 * * *`)
- **Payload Request**:
```json
{
  "url": "https://tudominio.com"
}
```
- **Respuesta JSON**:
```json
{
  "target": "https://tudominio.com",
  "score": 85,
  "total_findings": 2,
  "critical_count": 0,
  "high_count": 1,
  "medium_count": 1,
  "low_count": 0,
  "info_count": 0,
  "ssl_info": {
    "valid": true,
    "status": "Válido",
    "issuer": "Let's Encrypt",
    "days_remaining": 12
  },
  "dns_info": {
    "spf_found": true,
    "dmarc_found": false,
    "dmarc_policy": "none",
    "warnings": ["Registro DMARC no configurado o en modo p=none"]
  },
  "findings": [
    {
      "id": "TLS_EXPIRING_SOON",
      "name": "Certificado TLS Próximo a Caducar",
      "severity": "HIGH",
      "category": "Transport Security",
      "details": "El certificado expira en 12 días.",
      "educational_card": {
        "code_after": "certbot renew --dry-run"
      }
    }
  ]
}
```

### 2.2 Comprobación de Contraseñas Filtradas (k-Anonymity)
- **Endpoint**: `POST /api/check-pwned`
- **Frecuencia Recomendada (Cron)**: Semanal (`0 5 * * 1`)
- **Payload Request**:
```json
{
  "password": "clave_a_verificar"
}
```
- **Respuesta JSON**:
```json
{
  "is_leaked": true,
  "count": 4821,
  "prefix": "5BAA6"
}
```

### 2.3 Tracker de Huella Digital y Cuentas a Borrar
- **Endpoint**: `GET /api/tracker`
- **Respuesta**: Lista de cuentas monitorizadas con su estado (`pendiente`, `solicitado`, `confirmado`, `borrado`).

### 2.4 Checklist de Higiene Digital (7 Controles)
- **Endpoint**: `GET /api/hygiene`
- **Respuesta**:
```json
{
  "score": 71,
  "done_count": 5,
  "total": 7,
  "items": [ ... ]
}
```

---

## 3. Umbrales y Acciones del Jaguar Operator

| Condición Detectada | Nivel de Severidad | Acción / Notificación por Voz (Edge-TTS) |
| :--- | :--- | :--- |
| **Certificado TLS < 15 días** | `CRITICAL` | *"Daniel, atención: el certificado TLS de [dominio] expira en [días] días. Debemos renovarlo."* |
| **Puntuación Web < 70** | `HIGH` | *"Sentinel ha detectado debilidades en [dominio]. Te he preparado los parches de Nginx y Express en el panel."* |
| **DMARC ausente o p=none** | `MEDIUM` | *"El dominio [dominio] carece de política DMARC estricta contra suplantación de identidad."* |
| **Contraseña filtrada detectada** | `CRITICAL` | *"Alerta de seguridad: se ha detectado una credencial comprometida en brechas públicas."* |

---

## 4. Independencia de Módulos (DevSecOps vs Finanzas)

Sentinel opera de forma estrictamente aislada del módulo de trading y finanzas (`03_inversiones`). Todas las métricas, eventos de telemetría y alarmas son exclusivas de **seguridad, privacidad y cumplimiento normativo**.
