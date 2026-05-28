"""
bot/telegram_bot.py
-------------------
BOT DE TELEGRAM — Interfaz de demostración del sistema de cifrado híbrido.

¿Qué hace este bot?
    Permite enviar mensajes cifrados a través de Telegram y ver en tiempo
    real cómo funciona el cifrado híbrido completo (Salt + SHA + Vigenère +
    AES-256 + RSA). Ideal para demostrar el sistema con breakpoints.

Comandos disponibles:
    /start              → Mensaje de bienvenida y lista de comandos
    /ayuda              → Instrucciones de uso detalladas
    /enviar <mensaje>   → Cifra el mensaje y simula el ciclo completo:
                          1. Muestra el paquete cifrado en consola
                          2. Descifra el paquete en el mismo acto
                          3. Muestra el resultado en Telegram y consola
    /demo               → Ejecuta el ciclo con un mensaje de prueba predefinido

Configuración:
    Crear un archivo .env en la raíz del proyecto con:
        BOT_TOKEN=tu_token_de_telegram_aqui

    Obtener el token en Telegram hablando con @BotFather.

Dependencias:
    python-telegram-bot >= 20.0  (usa asyncio)
    python-dotenv
"""

import os
import json
import logging
import sys

# Asegura que el directorio raíz esté en el path para imports relativos
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from telegram import Update
from telegram.ext import Application, CommandHandler, ContextTypes
from dotenv import load_dotenv

from core.encrypt_flow import cifrar_mensaje
from core.decrypt_flow import descifrar_mensaje

# Cargar variables de entorno desde .env
load_dotenv()
BOT_TOKEN = os.getenv("BOT_TOKEN", "")

# Configurar logging para ver actividad en consola
logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(message)s",
    level=logging.INFO,
)
logger = logging.getLogger(__name__)


# ==========================================================================
# HANDLERS DE COMANDOS
# ==========================================================================

async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """
    Handler del comando /start.
    Da la bienvenida y explica los comandos disponibles.
    """
    texto = (
        "🔐 *Sistema de Mensajería Cifrada Híbrida*\n\n"
        "Este bot demuestra un algoritmo de cifrado que combina:\n"
        "  • Salt con timestamp\n"
        "  • Firma digital SHA-256 + RSA\n"
        "  • Vigenère modificado (mod 256)\n"
        "  • AES-256 (cifrado simétrico)\n"
        "  • RSA público (protege la clave AES)\n\n"
        "*Comandos disponibles:*\n"
        "  /enviar <mensaje> — Cifra y descifra un mensaje\n"
        "  /demo             — Prueba con mensaje predefinido\n"
        "  /ayuda            — Instrucciones detalladas\n\n"
        "_Observa la consola del servidor para ver cada paso del algoritmo._"
    )
    await update.message.reply_text(texto, parse_mode="Markdown")


async def cmd_ayuda(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """
    Handler del comando /ayuda.
    Explica el flujo de cifrado paso a paso.
    """
    texto = (
        "📖 *Guía del Sistema de Cifrado Híbrido*\n\n"
        "*FLUJO DE CIFRADO (6 pasos):*\n"
        "1️⃣ Salt: agrega timestamp al mensaje\n"
        "2️⃣ Firma: SHA-256 del msg+salt, firmado con RSA privada\n"
        "3️⃣ Vigenère: cifra bytes con clave compartida (mod 256)\n"
        "4️⃣ AES-256: cifra resultado con clave de sesión aleatoria\n"
        "5️⃣ RSA: cifra la clave AES con RSA pública del servidor\n"
        "6️⃣ Paquete: criptograma + clave cifrada + firma\n\n"
        "*FLUJO DE DESCIFRADO (5 pasos, orden inverso):*\n"
        "1️⃣ RSA privada descifra la clave AES\n"
        "2️⃣ AES descifra el criptograma → texto Vigenère\n"
        "3️⃣ Vigenère inverso → mensaje + salt\n"
        "4️⃣ Verifica firma SHA-256 con RSA pública del cliente\n"
        "5️⃣ Elimina salt → mensaje original\n\n"
        "*USO:*\n"
        "  /enviar Hola Mundo\n"
        "  /demo"
    )
    await update.message.reply_text(texto, parse_mode="Markdown")


async def cmd_enviar(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """
    Handler del comando /enviar <mensaje>.

    Ejecuta el ciclo completo de demostración:
        1. Cifra el mensaje (muestra cada paso en consola)
        2. Muestra el paquete cifrado en consola y en Telegram
        3. Descifra el paquete (muestra cada paso en consola)
        4. Responde en Telegram con el resultado y un resumen
    """
    # Verificar que se proporcionó un mensaje
    if not context.args:
        await update.message.reply_text(
            "⚠️ Uso: /enviar <tu mensaje>\n"
            "Ejemplo: /enviar Hola Mundo Secreto"
        )
        return

    mensaje_original = " ".join(context.args)
    usuario = update.effective_user.first_name

    await update.message.reply_text(
        f"🔄 Procesando mensaje de *{usuario}*...\n"
        f"Mensaje: `{mensaje_original}`\n\n"
        "_Observa la consola para ver cada paso del algoritmo._",
        parse_mode="Markdown",
    )

    logger.info(f"Usuario '{usuario}' envía: '{mensaje_original}'")

    try:
        # ---- CIFRADO ----
        logger.info("Iniciando cifrado...")
        paquete = cifrar_mensaje(mensaje_original)

        # Mostrar resumen del paquete cifrado en consola
        print("\n>>> PAQUETE CIFRADO GENERADO (Base64, primeros 50 chars):")
        for campo, valor in paquete.items():
            print(f"    {campo}: {valor[:50]}...")
        print()

        # ---- DESCIFRADO ----
        logger.info("Iniciando descifrado...")
        mensaje_recuperado = descifrar_mensaje(paquete)

        logger.info(f"Mensaje recuperado: '{mensaje_recuperado}'")

        # ---- RESPUESTA EN TELEGRAM ----
        respuesta = _formatear_respuesta(mensaje_original, mensaje_recuperado, paquete)
        await update.message.reply_text(respuesta, parse_mode="Markdown")

    except ValueError as e:
        # Firma inválida u otro error de verificación
        logger.error(f"Error de verificación: {e}")
        await update.message.reply_text(
            f"❌ *Error de seguridad:* {e}",
            parse_mode="Markdown",
        )
    except FileNotFoundError:
        await update.message.reply_text(
            "❌ No se encontraron las claves RSA.\n"
            "Ejecuta primero: `python generate_keys.py`",
            parse_mode="Markdown",
        )
    except Exception as e:
        logger.error(f"Error inesperado: {e}")
        await update.message.reply_text(f"❌ Error inesperado: {e}")


async def cmd_demo(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """
    Handler del comando /demo.
    Ejecuta el ciclo completo con un mensaje de prueba predefinido.
    """
    # Simula que el usuario envió /enviar con un mensaje de demo
    context.args = ["Mensaje", "de", "demostración", "UCSM", "2024"]
    await cmd_enviar(update, context)


# ==========================================================================
# FUNCIONES AUXILIARES
# ==========================================================================

def _formatear_respuesta(
    mensaje_original: str,
    mensaje_recuperado: str,
    paquete: dict,
) -> str:
    """
    Construye el mensaje de respuesta formateado para Telegram.

    Muestra el resultado del ciclo completo con los campos del paquete
    cifrado truncados para no superar el límite de Telegram (4096 chars).
    """
    exito = "✅" if mensaje_original == mensaje_recuperado else "❌"

    return (
        f"🔐 *Ciclo de Cifrado Híbrido Completo*\n\n"
        f"*Mensaje original:*\n`{mensaje_original}`\n\n"
        f"*Paquete cifrado (extracto Base64):*\n"
        f"  Criptograma AES : `{paquete['criptograma_aes'][:40]}...`\n"
        f"  IV AES          : `{paquete['iv']}`\n"
        f"  Clave AES (RSA) : `{paquete['clave_aes_cifrada'][:40]}...`\n"
        f"  Firma digital   : `{paquete['firma_digital'][:40]}...`\n\n"
        f"*Mensaje descifrado:*\n`{mensaje_recuperado}`\n\n"
        f"{exito} *Verificación:* {'EXITOSA — firma válida' if exito == '✅' else 'FALLIDA'}\n\n"
        f"_Ver consola del servidor para el detalle completo de cada paso._"
    )


# ==========================================================================
# PUNTO DE ENTRADA
# ==========================================================================

def main() -> None:
    """
    Configura y lanza el bot de Telegram.

    Registra todos los handlers de comandos y comienza el polling
    (el bot consulta continuamente nuevos mensajes).
    """
    if not BOT_TOKEN:
        print("\n[ERROR] No se encontró BOT_TOKEN.")
        print("  Crea un archivo .env con: BOT_TOKEN=tu_token_aqui")
        print("  Obtén el token hablando con @BotFather en Telegram.\n")
        return

    print("\n" + "=" * 52)
    print("  BOT DE CIFRADO HÍBRIDO — INICIANDO")
    print("=" * 52)
    print("  Comandos: /start, /enviar, /demo, /ayuda")
    print("  Presiona Ctrl+C para detener\n")

    # Construir la aplicación del bot
    app = Application.builder().token(BOT_TOKEN).build()

    # Registrar handlers de comandos
    app.add_handler(CommandHandler("start",  cmd_start))
    app.add_handler(CommandHandler("ayuda",  cmd_ayuda))
    app.add_handler(CommandHandler("enviar", cmd_enviar))
    app.add_handler(CommandHandler("demo",   cmd_demo))

    # Iniciar el bot (polling)
    app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
