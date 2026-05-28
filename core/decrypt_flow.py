"""
core/decrypt_flow.py
--------------------
FLUJO COMPLETO DE DESCIFRADO HÍBRIDO.

Este módulo invierte exactamente los 6 pasos de encrypt_flow.py:

    Paso 1 → RSA Privado    : descifra la clave AES con RSA privada del servidor
    Paso 2 → AES-256        : descifra el criptograma → obtiene texto Vigenère
    Paso 3 → Vigenère       : invierte Vigenère → obtiene mensaje salteado
    Paso 4 → Verificación   : comprueba la firma SHA-256 con RSA pública del cliente
    Paso 5 → Extracción     : elimina el salt → recupera el mensaje original

Si la firma digital no es válida en el Paso 4, se lanza una excepción:
el mensaje fue alterado o es falso y NO debe procesarse.
"""

import base64

from src.salt import extraer_mensaje
from src.sha_sign import verificar_firma
from src.vigenere import descifrar_vigenere, CLAVE_VIGENERE
from src.aes_cipher import descifrar_aes
from src.rsa_cipher import descifrar_con_rsa_privada


def descifrar_mensaje(
    paquete: dict,
    ruta_clave_privada_servidor: str = "keys/server_private.pem",
    ruta_clave_publica_cliente: str  = "keys/client_public.pem",
) -> str:
    """
    Ejecuta el flujo completo de descifrado sobre el paquete recibido.

    Imprime en consola el estado de cada paso para facilitar la depuración
    y la demostración con breakpoints en la sustentación.

    Parámetros:
        paquete:                      dict con los cuatro campos en Base64
                                      (generado por encrypt_flow.cifrar_mensaje)
        ruta_clave_privada_servidor:  archivo server_private.pem (descifra clave AES)
        ruta_clave_publica_cliente:   archivo client_public.pem  (verifica firma)

    Retorna:
        mensaje original descifrado y verificado como string

    Lanza:
        ValueError si la firma digital no es válida
    """
    _separador()
    print("  INICIO DEL PROCESO DE DESCIFRADO HÍBRIDO")
    _separador()

    # Decodificar los componentes del paquete desde Base64
    criptograma_aes   = base64.b64decode(paquete["criptograma_aes"])
    iv                = base64.b64decode(paquete["iv"])
    clave_aes_cifrada = base64.b64decode(paquete["clave_aes_cifrada"])
    firma             = base64.b64decode(paquete["firma_digital"])

    # ------------------------------------------------------------------
    # PASO 1: Descifrar la clave AES con RSA privada del servidor
    # ------------------------------------------------------------------
    print(f"\n[PASO 1] DESCIFRADO DE CLAVE AES CON RSA PRIVADA DEL SERVIDOR")
    clave_aes = descifrar_con_rsa_privada(clave_aes_cifrada, ruta_clave_privada_servidor)
    print(f"  Clave AES recuperada (hex): {clave_aes.hex()}")
    print(f"  Longitud: {len(clave_aes)} bytes (debe ser 32)")

    # ------------------------------------------------------------------
    # PASO 2: Descifrar AES → obtener texto cifrado con Vigenère
    # ------------------------------------------------------------------
    print(f"\n[PASO 2] DESCIFRADO AES-256")
    print(f"  IV (hex): {iv.hex()}")
    texto_vigenere = descifrar_aes(criptograma_aes, clave_aes, iv)
    print(f"  Texto Vigenère recuperado (hex): {texto_vigenere.hex()[:64]}...")

    # ------------------------------------------------------------------
    # PASO 3: Invertir Vigenère → obtener mensaje salteado
    # ------------------------------------------------------------------
    print(f"\n[PASO 3] INVERSIÓN VIGENÈRE MODIFICADO (mod 256)")
    print(f"  Clave Vigenère: '{CLAVE_VIGENERE}'")
    mensaje_salteado_bytes = descifrar_vigenere(texto_vigenere, CLAVE_VIGENERE)
    mensaje_salteado = mensaje_salteado_bytes.decode("utf-8")
    print(f"  Mensaje salteado recuperado: {mensaje_salteado}")

    # ------------------------------------------------------------------
    # PASO 4: Verificar firma digital SHA-256 con RSA pública del cliente
    # ------------------------------------------------------------------
    print(f"\n[PASO 4] VERIFICACIÓN DE FIRMA DIGITAL (SHA-256 + RSA pública)")
    es_valida = verificar_firma(mensaje_salteado, firma, ruta_clave_publica_cliente)

    if es_valida:
        print("  [OK] Firma VÁLIDA → mensaje auténtico e íntegro")
    else:
        print("  [!!] Firma INVÁLIDA → mensaje comprometido o falso")
        raise ValueError(
            "La firma digital no es válida. El mensaje fue alterado o es ilegítimo."
        )

    # ------------------------------------------------------------------
    # PASO 5: Extraer mensaje original eliminando el salt
    # ------------------------------------------------------------------
    print(f"\n[PASO 5] EXTRACCIÓN DEL MENSAJE ORIGINAL (eliminando salt)")
    mensaje_original = extraer_mensaje(mensaje_salteado)
    print(f"  Mensaje original: {mensaje_original}")

    _separador()
    print("  DESCIFRADO COMPLETADO — Mensaje recuperado y verificado")
    _separador()

    return mensaje_original


def _separador() -> None:
    """Imprime una línea separadora para organizar la salida de consola."""
    print("\n" + "=" * 56)
