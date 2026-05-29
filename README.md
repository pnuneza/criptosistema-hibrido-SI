# Sistema de Mensajería Cifrada Híbrida

Bot de Telegram que implementa un algoritmo de cifrado híbrido propio combinando cuatro capas de seguridad. Proyecto universitario de criptografía — UCSM.

---

## Descripción

El sistema protege cada mensaje aplicando sucesivamente: un salt de unicidad, una firma digital, cifrado por sustitución de bytes, cifrado simétrico de bloque y cifrado asimétrico para transportar la clave de sesión. El resultado es un paquete cifrado que garantiza **confidencialidad**, **autenticidad** e **integridad**.

---

## Algoritmos aplicados (en orden exacto)

### Cifrado — 6 pasos

| Paso | Algoritmo | Descripción |
|------|-----------|-------------|
| 1 | **Salt + Timestamp** | Se concatena la fecha/hora UTC al mensaje para que mensajes iguales produzcan cifrados distintos |
| 2 | **SHA-256 + RSA privada** | Se calcula el hash del mensaje salteado y se firma con la clave privada del cliente → Firma Digital |
| 3 | **Vigenère mod 256** | Se cifra byte a byte usando una clave compartida; opera sobre bytes (0-255), no sobre el alfabeto clásico |
| 4 | **AES-256 CBC** | Se cifra el resultado anterior con una clave de sesión aleatoria de 256 bits y un IV único |
| 5 | **RSA pública del servidor** | Se cifra la clave AES con la clave pública del servidor (solo el servidor puede recuperarla) |
| 6 | **Empaquetado** | Se agrupan en Base64: criptograma AES + IV + clave AES cifrada + firma digital |

### Descifrado — 5 pasos (orden inverso)

| Paso | Operación |
|------|-----------|
| 1 | RSA privada del servidor descifra la clave AES |
| 2 | AES descifra el criptograma → se obtiene el texto cifrado con Vigenère |
| 3 | Vigenère inverso → se obtiene el mensaje con salt |
| 4 | Se verifica la firma SHA-256 con la clave pública del cliente |
| 5 | Se elimina el salt → se recupera el mensaje original |

---

## Estructura del proyecto

```
proyecto-cifrado/
├── keys/                    ← Claves RSA (generadas localmente, NO en git)
├── src/
│   ├── salt.py              ← Salt con timestamp
│   ├── sha_sign.py          ← Firma digital SHA-256 + RSA
│   ├── vigenere.py          ← Vigenère modificado (mod 256, bytes)
│   ├── aes_cipher.py        ← AES-256 CBC
│   └── rsa_cipher.py        ← Cifrado/descifrado RSA-OAEP
├── core/
│   ├── encrypt_flow.py      ← Flujo completo de cifrado (6 pasos)
│   └── decrypt_flow.py      ← Flujo completo de descifrado (5 pasos)
├── bot/
│   └── telegram_bot.py      ← Bot de Telegram
├── tests/
│   └── test_flow.py         ← 22 pruebas unitarias e integración
├── generate_keys.py         ← Generador de claves RSA
├── .env.example             ← Plantilla de configuración
├── requirements.txt
└── README.md
```

---

## Instalación paso a paso

### 1. Clonar el repositorio

```bash
git clone <url-del-repositorio>
cd proyecto-cifrado
```

### 2. Crear y activar un entorno virtual (recomendado)

```bash
python -m venv venv

# Windows
venv\Scripts\activate

# Linux / macOS
source venv/bin/activate
```

### 3. Instalar dependencias

```bash
pip install -r requirements.txt
```

### 4. Generar las claves RSA

Cada desarrollador debe generar su propio par de claves. Las claves **no se comparten** a través del repositorio.

```bash
python generate_keys.py
```

Esto crea cuatro archivos en `keys/` (ignorados por git):

```
keys/client_private.pem   ← firma mensajes (no compartir)
keys/client_public.pem    ← verifica firmas
keys/server_private.pem   ← descifra la clave AES (no compartir)
keys/server_public.pem    ← cifra la clave AES
```

### 5. Configurar el token del bot

Copiar `.env.example` como `.env` y completar con el token real:

```bash
# Windows
copy .env.example .env

# Linux / macOS
cp .env.example .env
```

Editar `.env`:

```
BOT_TOKEN=tu_token_de_telegram_aqui
```

El token se obtiene hablando con **@BotFather** en Telegram (`/newbot`).

### 6. Ejecutar el bot

```bash
python bot/telegram_bot.py
```

---

## Comandos del bot

| Comando | Descripción |
|---------|-------------|
| `/start` | Muestra el menú principal con botones interactivos |
| `/demo` | Prueba automática con mensaje predefinido; muestra todo el proceso en consola |
| `/ayuda` | Explicación detallada de cada capa del algoritmo |

### Flujos interactivos (via botones)

| Botón | Flujo |
|-------|-------|
| 🔐 **Cifrar mensaje** | El bot solicita el mensaje y muestra el resultado cifrado con opción de ver la transformación paso a paso |
| 🔓 **Descifrar mensaje** | El bot solicita el criptograma (JSON) y devuelve el mensaje original verificado con estado de firma |
| 🔬 **Ver proceso completo** | Muestra cada uno de los 5 pasos con entrada, salida y explicación educativa |
| ℹ️ **Sobre el algoritmo** | Explica brevemente cada capa de seguridad usada |

La consola del servidor muestra el estado de cada paso del algoritmo, ideal para demostraciones con breakpoints.

---

## Ejecutar los tests

```bash
pytest tests/test_flow.py -v
```

La suite cubre 22 casos:

- Salt: unicidad por llamada y recuperación del mensaje original
- Vigenère: reversibilidad, operación mod 256 con bytes altos, clave cíclica
- AES-256: cifrado/descifrado, tamaño de clave, unicidad del IV
- Firma digital: verificación válida, detección de mensaje alterado, firma corrupta
- Flujo completo: integración end-to-end, caracteres especiales, detección de paquete alterado

---

## Dependencias

| Librería | Versión | Uso |
|----------|---------|-----|
| `pycryptodome` | 3.20.0 | RSA, AES, SHA-256, PKCS#1, OAEP |
| `python-telegram-bot` | 22.7 | Interfaz del bot de Telegram |
| `python-dotenv` | 1.0.0 | Carga del token desde `.env` |
| `pytest` | 7.4.4 | Framework de pruebas |

---

## Notas de seguridad

- Los archivos en `keys/` son privados y están en `.gitignore` — **no subirlos al repositorio**
- El archivo `.env` con el token también está en `.gitignore` — **no subirlo**
- Cada persona que clone el proyecto debe ejecutar `python generate_keys.py` para generar sus propias claves
- La clave Vigenère compartida está definida en `src/vigenere.py` como constante (`CLAVE_VIGENERE`)

---

*Proyecto universitario de criptografía — UCSM 2026*
