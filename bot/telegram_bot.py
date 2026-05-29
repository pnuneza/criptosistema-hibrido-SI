"""
bot/telegram_bot.py
-------------------
BOT DE TELEGRAM — Interfaz interactiva y educativa del sistema de cifrado híbrido.

Flujos disponibles:
    /start              → Menú principal con botones InlineKeyboard
    🔐 Cifrar mensaje   → Solicita texto, cifra y muestra resultado + pasos
    🔓 Descifrar        → Solicita JSON del paquete, descifra y verifica firma
    🔬 Ver proceso      → Demo completo con transformación paso a paso
    ℹ️ Sobre el algo    → Descripción educativa de cada capa
    /demo               → Demo rápido con mensaje predefinido

Configuración:
    Crear .env en la raíz con: BOT_TOKEN=tu_token_aqui
    Obtener el token hablando con @BotFather en Telegram.

Dependencias:
    python-telegram-bot >= 20.0
    python-dotenv
"""

import html
import json
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dotenv import load_dotenv
from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    ConversationHandler,
    MessageHandler,
    filters,
)

from core.decrypt_flow import descifrar_mensaje
from core.encrypt_flow import cifrar_mensaje_con_pasos

load_dotenv()
BOT_TOKEN = os.getenv("BOT_TOKEN", "")

logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(message)s",
    level=logging.INFO,
)
logger = logging.getLogger(__name__)

# Estados del ConversationHandler
MENU, WAITING_ENCRYPT, WAITING_DECRYPT = range(3)

_DEMO_MSG = "Mensaje de demostración UCSM 2026"

_TEXTO_MENU = (
    "🔐 <b>Sistema de Mensajería Cifrada Híbrida</b>\n\n"
    "Demuestra un criptosistema de 5 capas:\n"
    "🧂 Salt  ·  ✍️ Firma RSA  ·  🔀 Vigenère  ·  🔒 AES-256  ·  🗝️ RSA\n\n"
    "Elige una opción:"
)


# ==========================================================================
# TECLADOS INLINE
# ==========================================================================

def _kb_menu() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("🔐 Cifrar mensaje",       callback_data="cifrar")],
        [InlineKeyboardButton("🔓 Descifrar mensaje",    callback_data="descifrar")],
        [InlineKeyboardButton("🔬 Ver proceso completo", callback_data="proceso")],
        [InlineKeyboardButton("ℹ️ Sobre el algoritmo",   callback_data="sobre")],
    ])


def _kb_volver(label: str = "◀️ Menú principal") -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup([[InlineKeyboardButton(label, callback_data="volver")]])


def _kb_resultado() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("🔬 Ver transformación paso a paso", callback_data="ver_pasos")],
        [InlineKeyboardButton("◀️ Menú principal",                 callback_data="volver")],
    ])


# ==========================================================================
# HANDLERS DE COMANDOS
# ==========================================================================

async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> int:
    if update.message:
        await update.message.reply_text(
            _TEXTO_MENU, parse_mode="HTML", reply_markup=_kb_menu()
        )
    else:
        query = update.callback_query
        await query.answer()
        await query.edit_message_text(
            _TEXTO_MENU, parse_mode="HTML", reply_markup=_kb_menu()
        )
    return MENU


async def cmd_demo(update: Update, context: ContextTypes.DEFAULT_TYPE) -> int:
    await update.message.reply_text(
        f"🔄 <b>Demo</b> — Cifrando: <code>{html.escape(_DEMO_MSG)}</code>…",
        parse_mode="HTML",
    )
    return await _run_demo(update.message.reply_text, context)


# ==========================================================================
# HANDLERS DE CALLBACKS (botones InlineKeyboard)
# ==========================================================================

async def btn_cifrar(update: Update, context: ContextTypes.DEFAULT_TYPE) -> int:
    query = update.callback_query
    await query.answer()
    await query.edit_message_text(
        "🔐 <b>Cifrar mensaje</b>\n\nEscribe el texto que quieres cifrar:",
        parse_mode="HTML",
        reply_markup=_kb_volver("◀️ Cancelar"),
    )
    return WAITING_ENCRYPT


async def btn_descifrar(update: Update, context: ContextTypes.DEFAULT_TYPE) -> int:
    query = update.callback_query
    await query.answer()
    await query.edit_message_text(
        "🔓 <b>Descifrar mensaje</b>\n\n"
        "Pega el paquete cifrado en formato JSON\n"
        "<i>(el que te mostré al cifrar)</i>:",
        parse_mode="HTML",
        reply_markup=_kb_volver("◀️ Cancelar"),
    )
    return WAITING_DECRYPT


async def btn_proceso(update: Update, context: ContextTypes.DEFAULT_TYPE) -> int:
    query = update.callback_query
    await query.answer("Ejecutando demo…")
    await query.edit_message_text(
        f"🔬 <b>Proceso completo</b>\n"
        f"Cifrando: <code>{html.escape(_DEMO_MSG)}</code>…",
        parse_mode="HTML",
    )
    return await _run_demo(query.edit_message_text, context)


async def btn_sobre(update: Update, context: ContextTypes.DEFAULT_TYPE) -> int:
    query = update.callback_query
    await query.answer()
    texto = (
        "ℹ️ <b>Sobre el algoritmo</b>\n\n"

        "🧂 <b>1. Salt con Timestamp</b>\n"
        "Concatena la hora UTC exacta al mensaje antes de cifrarlo. "
        "Garantiza que dos mensajes idénticos produzcan criptogramas distintos.\n\n"

        "🔀 <b>2. Vigenère Modificado (mod 256)</b>\n"
        "Opera byte a byte: <code>C[i] = (M[i] + K[i mod n]) mod 256</code>. "
        "A diferencia del Vigenère clásico (mod 26), funciona con cualquier dato binario.\n\n"

        "🔒 <b>3. AES-256 CBC</b>\n"
        "Cifrado simétrico con clave de sesión aleatoria de 256 bits. "
        "Modo CBC: cada bloque cifrado depende del anterior — sin patrones repetidos.\n\n"

        "🗝️ <b>4. RSA Asimétrico</b>\n"
        "La clave AES se cifra con la clave pública del servidor. "
        "Solo el servidor puede recuperarla con su clave privada.\n\n"

        "✍️ <b>5. Firma Digital SHA-256</b>\n"
        "Hash SHA-256 del mensaje+salt, firmado con RSA privada del cliente. "
        "Garantiza <b>autenticidad</b> (quién lo envió) e <b>integridad</b> (no fue alterado)."
    )
    await query.edit_message_text(texto, parse_mode="HTML", reply_markup=_kb_volver())
    return MENU


async def btn_ver_pasos(update: Update, context: ContextTypes.DEFAULT_TYPE) -> int:
    query = update.callback_query
    pasos = context.user_data.get("ultimos_pasos")
    if not pasos:
        await query.answer("⚠️ Cifra un mensaje primero.", show_alert=True)
        return MENU
    await query.answer()
    texto = "🔬 <b>Transformación paso a paso</b>\n\n" + _formatear_pasos(pasos)
    await query.edit_message_text(
        texto[:4090], parse_mode="HTML", reply_markup=_kb_volver()
    )
    return MENU


async def btn_volver(update: Update, context: ContextTypes.DEFAULT_TYPE) -> int:
    query = update.callback_query
    await query.answer()
    await query.edit_message_text(_TEXTO_MENU, parse_mode="HTML", reply_markup=_kb_menu())
    return MENU


# ==========================================================================
# HANDLERS DE MENSAJES DE TEXTO
# ==========================================================================

async def handle_encrypt_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> int:
    mensaje = update.message.text.strip()
    preview = html.escape(mensaje[:60]) + ("…" if len(mensaje) > 60 else "")
    await update.message.reply_text(
        f"⏳ Cifrando <code>{preview}</code>…", parse_mode="HTML"
    )
    try:
        paquete, pasos = cifrar_mensaje_con_pasos(mensaje)
        context.user_data["ultimo_paquete"] = paquete
        context.user_data["ultimos_pasos"] = pasos

        texto = (
            f"✅ <b>Mensaje cifrado exitosamente</b>\n\n"
            f"<b>Original:</b> <code>{html.escape(mensaje[:80])}"
            f"{'…' if len(mensaje) > 80 else ''}</code>\n\n"
            f"<b>Componentes del paquete (Base64):</b>\n"
            f"🔵 AES: <code>{paquete['criptograma_aes'][:36]}…</code>\n"
            f"🟡 IV:  <code>{paquete['iv']}</code>\n"
            f"🔴 RSA: <code>{paquete['clave_aes_cifrada'][:36]}…</code>\n"
            f"🟢 Sig: <code>{paquete['firma_digital'][:36]}…</code>"
        )
        await update.message.reply_text(
            texto, parse_mode="HTML", reply_markup=_kb_resultado()
        )

        # JSON completo para copiar y usar en el flujo de descifrado
        paquete_json = json.dumps(paquete, indent=2)
        await update.message.reply_text(
            f"📋 <b>Copia este JSON para descifrar:</b>\n\n"
            f"<pre>{html.escape(paquete_json)}</pre>",
            parse_mode="HTML",
        )
    except FileNotFoundError:
        await update.message.reply_text(
            "❌ No se encontraron las claves RSA.\n"
            "Ejecuta: <code>python generate_keys.py</code>",
            parse_mode="HTML",
        )
    except Exception as e:
        logger.error(f"Error cifrando: {e}")
        await update.message.reply_text(
            f"❌ Error inesperado: {html.escape(str(e))}", parse_mode="HTML"
        )
    return MENU


async def handle_decrypt_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> int:
    texto = update.message.text.strip()
    try:
        paquete = json.loads(texto)
    except json.JSONDecodeError:
        await update.message.reply_text(
            "⚠️ <b>Formato inválido.</b> Pega el JSON completo.\n\n"
            "Esperado:\n"
            "<pre>{\"criptograma_aes\": \"…\", \"iv\": \"…\",\n"
            " \"clave_aes_cifrada\": \"…\", \"firma_digital\": \"…\"}</pre>",
            parse_mode="HTML",
        )
        return WAITING_DECRYPT

    await update.message.reply_text("⏳ Descifrando y verificando firma…", parse_mode="HTML")
    try:
        mensaje_recuperado = descifrar_mensaje(paquete)
        await update.message.reply_text(
            f"✅ <b>Mensaje descifrado exitosamente</b>\n\n"
            f"<b>Mensaje original:</b>\n"
            f"<code>{html.escape(mensaje_recuperado)}</code>\n\n"
            f"🔏 <b>Firma digital:</b> VÁLIDA ✅\n"
            f"<i>Autenticidad e integridad verificadas.</i>",
            parse_mode="HTML",
            reply_markup=_kb_volver(),
        )
    except ValueError as e:
        await update.message.reply_text(
            f"❌ <b>Firma digital inválida</b>\n\n"
            f"El mensaje fue alterado o el paquete está corrupto.\n"
            f"<code>{html.escape(str(e))}</code>",
            parse_mode="HTML",
            reply_markup=_kb_volver(),
        )
    except Exception as e:
        logger.error(f"Error descifrando: {e}")
        await update.message.reply_text(
            f"❌ Error: {html.escape(str(e))}", parse_mode="HTML", reply_markup=_kb_volver()
        )
    return MENU


# ==========================================================================
# HELPERS
# ==========================================================================

async def _run_demo(send_fn, context: ContextTypes.DEFAULT_TYPE) -> int:
    """Ejecuta el ciclo completo con el mensaje de demo y envía/edita el resultado."""
    try:
        paquete, pasos = cifrar_mensaje_con_pasos(_DEMO_MSG)
        context.user_data["ultimo_paquete"] = paquete
        context.user_data["ultimos_pasos"] = pasos
        msg_recuperado = descifrar_mensaje(paquete)

        texto = (
            f"✅ <b>Demo completado</b>\n\n"
            f"<b>Cifrado:</b>    <code>{html.escape(_DEMO_MSG)}</code>\n"
            f"<b>Recuperado:</b> <code>{html.escape(msg_recuperado)}</code>\n\n"
            f"<b>Capas aplicadas:</b>\n"
            f"🧂 Salt → ✍️ Firma → 🔀 Vigenère → 🔒 AES → 🗝️ RSA\n\n"
            f"🔏 <i>Firma digital verificada ✅</i>"
        )
        kb = InlineKeyboardMarkup([
            [InlineKeyboardButton("🔬 Ver transformación paso a paso", callback_data="ver_pasos")],
            [InlineKeyboardButton("🏠 Menú principal",                 callback_data="volver")],
        ])
        await send_fn(texto, parse_mode="HTML", reply_markup=kb)
    except FileNotFoundError:
        await send_fn(
            "❌ Claves RSA no encontradas.\nEjecuta: <code>python generate_keys.py</code>",
            parse_mode="HTML",
            reply_markup=_kb_volver(),
        )
    except Exception as e:
        logger.error(f"Error en demo: {e}")
        await send_fn(
            f"❌ Error en demo: {html.escape(str(e))}",
            parse_mode="HTML",
            reply_markup=_kb_volver(),
        )
    return MENU


def _formatear_pasos(pasos: list) -> str:
    """Formatea la lista de pasos intermedios como HTML para Telegram."""
    lineas = []
    for i, p in enumerate(pasos, 1):
        lineas += [
            f"{'─' * 22}",
            f"{i}️⃣ {p['emoji']} <b>{html.escape(p['nombre'])}</b>",
            f"{'─' * 22}",
            *(
                [f"📥 <b>Entrada:</b> {html.escape(p['nota_entrada'])}",
                 f"   <code>{html.escape(str(p['entrada']))}</code>"]
                if p.get("nota_entrada") else
                [f"📥 <b>Entrada:</b> <code>{html.escape(str(p['entrada']))}</code>"]
            ),
            f"📤 <b>Salida:</b>  <code>{html.escape(str(p['salida']))}</code>",
            f"💡 <i>{html.escape(p['descripcion'])}</i>",
            "",
        ]
    return "\n".join(lineas)


# ==========================================================================
# PUNTO DE ENTRADA
# ==========================================================================

def main() -> None:
    if not BOT_TOKEN:
        print("\n[ERROR] No se encontró BOT_TOKEN.")
        print("  Crea .env con: BOT_TOKEN=tu_token_aqui\n")
        return

    print("\n" + "=" * 52)
    print("  BOT DE CIFRADO HÍBRIDO — INICIANDO")
    print("=" * 52)
    print("  Comandos: /start, /demo")
    print("  Presiona Ctrl+C para detener\n")

    app = Application.builder().token(BOT_TOKEN).build()

    conv = ConversationHandler(
        entry_points=[
            CommandHandler("start", cmd_start),
            CommandHandler("demo",  cmd_demo),
        ],
        states={
            MENU: [
                CallbackQueryHandler(btn_cifrar,    pattern="^cifrar$"),
                CallbackQueryHandler(btn_descifrar, pattern="^descifrar$"),
                CallbackQueryHandler(btn_proceso,   pattern="^proceso$"),
                CallbackQueryHandler(btn_sobre,     pattern="^sobre$"),
                CallbackQueryHandler(btn_ver_pasos, pattern="^ver_pasos$"),
                CallbackQueryHandler(btn_volver,    pattern="^volver$"),
            ],
            WAITING_ENCRYPT: [
                MessageHandler(filters.TEXT & ~filters.COMMAND, handle_encrypt_message),
                CallbackQueryHandler(btn_volver, pattern="^volver$"),
            ],
            WAITING_DECRYPT: [
                MessageHandler(filters.TEXT & ~filters.COMMAND, handle_decrypt_message),
                CallbackQueryHandler(btn_volver, pattern="^volver$"),
            ],
        },
        fallbacks=[
            CommandHandler("start", cmd_start),
            CommandHandler("demo",  cmd_demo),
        ],
        per_user=True,
        per_chat=True,
    )
    app.add_handler(conv)
    app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
