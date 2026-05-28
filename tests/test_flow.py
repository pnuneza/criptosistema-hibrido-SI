"""
tests/test_flow.py
------------------
Suite de pruebas unitarias e integración para el sistema de cifrado híbrido.

Cobertura de pruebas:
    - Salt: agregar y extraer timestamp
    - Vigenère: cifrado/descifrado + verificación mod 256
    - AES-256: cifrado/descifrado + generación de clave
    - Firma digital: firma RSA + verificación con clave válida e inválida
    - Flujo completo: cifrado → descifrado → mensaje recuperado correctamente
    - Unicidad: el mismo mensaje produce paquetes diferentes (por el salt)

Requisito previo:
    Tener las claves RSA generadas:  python generate_keys.py

Ejecutar todas las pruebas:
    pytest tests/test_flow.py -v

Ejecutar una prueba específica:
    pytest tests/test_flow.py::test_flujo_completo -v
"""

import sys
import os
import time

# Agrega el directorio raíz al path para poder importar los módulos del proyecto
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from src.salt import agregar_salt, extraer_mensaje
from src.vigenere import cifrar_vigenere, descifrar_vigenere, CLAVE_VIGENERE
from src.aes_cipher import generar_clave_aes, cifrar_aes, descifrar_aes
from src.sha_sign import firmar_mensaje, verificar_firma
from core.encrypt_flow import cifrar_mensaje
from core.decrypt_flow import descifrar_mensaje


# ==========================================================================
# PRUEBAS DE SALT
# ==========================================================================

class TestSalt:

    def test_agregar_salt_contiene_mensaje_original(self):
        """El mensaje salteado debe contener el mensaje original."""
        mensaje = "Hola Mundo"
        salteado = agregar_salt(mensaje)
        assert mensaje in salteado

    def test_agregar_salt_contiene_separador(self):
        """El formato debe ser 'mensaje|timestamp' con el separador '|'."""
        salteado = agregar_salt("prueba")
        assert "|" in salteado

    def test_extraer_mensaje_recupera_original(self):
        """Extraer el salt debe devolver exactamente el mensaje original."""
        mensaje = "Mensaje con | barra vertical incluida"
        salteado = agregar_salt(mensaje)
        recuperado = extraer_mensaje(salteado)
        assert recuperado == mensaje

    def test_salt_unico_por_llamada(self):
        """Dos llamadas con el mismo mensaje deben producir salts diferentes."""
        s1 = agregar_salt("mismo mensaje")
        time.sleep(0.01)  # Pausa mínima para garantizar timestamps distintos
        s2 = agregar_salt("mismo mensaje")
        assert s1 != s2


# ==========================================================================
# PRUEBAS DE VIGENÈRE MODIFICADO
# ==========================================================================

class TestVigenere:

    def test_cifrado_descifrado_texto_simple(self):
        """Vigenère debe ser reversible con texto ASCII simple."""
        texto = b"Texto de prueba para el cifrado Vigenere"
        cifrado = cifrar_vigenere(texto, CLAVE_VIGENERE)
        descifrado = descifrar_vigenere(cifrado, CLAVE_VIGENERE)
        assert descifrado == texto

    def test_cifrado_modifica_el_texto(self):
        """El texto cifrado debe ser diferente al original."""
        texto = b"Mensaje secreto"
        cifrado = cifrar_vigenere(texto, CLAVE_VIGENERE)
        assert cifrado != texto

    def test_operacion_mod_256_bytes_altos(self):
        """Vigenère debe manejar bytes con valores > 127 sin overflow."""
        # Bytes con valores altos que al sumar superarían 255
        texto = bytes([200, 210, 220, 230, 240, 250, 255])
        clave = "ABC"   # A=65, B=66, C=67
        cifrado = cifrar_vigenere(texto, clave)

        # Todos los valores cifrados deben estar en el rango válido 0-255
        assert all(0 <= b <= 255 for b in cifrado)

        # La operación debe ser reversible
        descifrado = descifrar_vigenere(cifrado, clave)
        assert descifrado == texto

    def test_clave_mas_corta_que_texto(self):
        """La clave debe repetirse cíclicamente cuando el texto es más largo."""
        texto = b"A" * 100     # texto largo
        clave = "XY"           # clave corta
        cifrado = cifrar_vigenere(texto, clave)
        descifrado = descifrar_vigenere(cifrado, clave)
        assert descifrado == texto

    def test_bytes_en_rango_valido(self):
        """El resultado siempre debe tener bytes en rango 0-255."""
        texto = bytes(range(256))   # todos los valores posibles de byte
        cifrado = cifrar_vigenere(texto, CLAVE_VIGENERE)
        assert all(0 <= b <= 255 for b in cifrado)


# ==========================================================================
# PRUEBAS DE AES-256
# ==========================================================================

class TestAES:

    def test_cifrado_descifrado_basico(self):
        """AES debe descifrar correctamente lo que cifró."""
        datos = b"Datos confidenciales de prueba para AES-256"
        clave = generar_clave_aes()
        cifrado, iv = cifrar_aes(datos, clave)
        descifrado = descifrar_aes(cifrado, clave, iv)
        assert descifrado == datos

    def test_clave_es_32_bytes(self):
        """La clave AES-256 debe ser de exactamente 32 bytes (256 bits)."""
        clave = generar_clave_aes()
        assert len(clave) == 32

    def test_iv_es_diferente_cada_vez(self):
        """Cada cifrado debe generar un IV diferente."""
        datos = b"mismo contenido"
        clave = generar_clave_aes()
        _, iv1 = cifrar_aes(datos, clave)
        _, iv2 = cifrar_aes(datos, clave)
        assert iv1 != iv2

    def test_cifrado_diferente_con_mismo_contenido(self):
        """El mismo contenido cifrado dos veces debe producir criptogramas distintos."""
        datos = b"mismo contenido"
        clave = generar_clave_aes()
        c1, _ = cifrar_aes(datos, clave)
        c2, _ = cifrar_aes(datos, clave)
        assert c1 != c2  # diferente porque el IV es aleatorio


# ==========================================================================
# PRUEBAS DE FIRMA DIGITAL
# ==========================================================================

class TestFirmaDigital:

    def test_firma_y_verificacion_valida(self):
        """Una firma generada con la clave privada debe verificarse con la pública."""
        mensaje = "Mensaje para firmar digitalmente en la sustentación"
        firma = firmar_mensaje(mensaje, "keys/client_private.pem")
        es_valida = verificar_firma(mensaje, firma, "keys/client_public.pem")
        assert es_valida is True

    def test_firma_invalida_si_mensaje_alterado(self):
        """Si el mensaje fue modificado, la verificación debe fallar."""
        mensaje_original = "Mensaje original"
        firma = firmar_mensaje(mensaje_original, "keys/client_private.pem")

        mensaje_alterado = "Mensaje ALTERADO"
        es_valida = verificar_firma(mensaje_alterado, firma, "keys/client_public.pem")
        assert es_valida is False

    def test_firma_invalida_si_firma_modificada(self):
        """Una firma corrupta o modificada debe ser detectada."""
        mensaje = "Mensaje de prueba"
        firma = firmar_mensaje(mensaje, "keys/client_private.pem")

        # Corromper la firma cambiando el primer byte
        firma_corrupta = bytes([firma[0] ^ 0xFF]) + firma[1:]
        es_valida = verificar_firma(mensaje, firma_corrupta, "keys/client_public.pem")
        assert es_valida is False

    def test_firma_tiene_longitud_esperada(self):
        """La firma RSA-2048 debe tener 256 bytes."""
        firma = firmar_mensaje("prueba", "keys/client_private.pem")
        assert len(firma) == 256


# ==========================================================================
# PRUEBAS DEL FLUJO COMPLETO
# ==========================================================================

class TestFlujoCompleto:

    def test_cifrado_descifrado_mensaje_simple(self):
        """El flujo completo debe recuperar exactamente el mensaje original."""
        mensaje = "Hola, este es un mensaje de prueba para la sustentación!"
        paquete = cifrar_mensaje(mensaje)
        recuperado = descifrar_mensaje(paquete)
        assert recuperado == mensaje

    def test_cifrado_descifrado_mensaje_con_caracteres_especiales(self):
        """El sistema debe manejar caracteres especiales y tildes."""
        mensaje = "¡Cifrado híbrido con caracteres especiales: áéíóú ñ @#$%"
        paquete = cifrar_mensaje(mensaje)
        recuperado = descifrar_mensaje(paquete)
        assert recuperado == mensaje

    def test_paquete_tiene_todos_los_campos(self):
        """El paquete cifrado debe tener los cuatro campos requeridos."""
        paquete = cifrar_mensaje("test")
        assert "criptograma_aes"   in paquete
        assert "iv"                in paquete
        assert "clave_aes_cifrada" in paquete
        assert "firma_digital"     in paquete

    def test_mismo_mensaje_produce_paquetes_distintos(self):
        """El salt hace que el mismo mensaje produzca paquetes diferentes."""
        mensaje = "Mensaje repetido"
        p1 = cifrar_mensaje(mensaje)
        time.sleep(0.01)
        p2 = cifrar_mensaje(mensaje)

        # Los criptogramas deben ser distintos porque el salt + IV son únicos
        assert p1["criptograma_aes"] != p2["criptograma_aes"]

    def test_paquete_alterado_falla_verificacion(self):
        """Si se altera el paquete cifrado, la firma debe detectarlo."""
        paquete = cifrar_mensaje("Mensaje legítimo")

        # Corromper el criptograma AES
        import base64
        criptograma_bytes = base64.b64decode(paquete["criptograma_aes"])
        criptograma_corrupto = bytes([criptograma_bytes[0] ^ 0xFF]) + criptograma_bytes[1:]
        paquete_alterado = dict(paquete)
        paquete_alterado["criptograma_aes"] = base64.b64encode(criptograma_corrupto).decode()

        # El descifrado debe lanzar una excepción (firma inválida o error AES)
        with pytest.raises(Exception):
            descifrar_mensaje(paquete_alterado)
