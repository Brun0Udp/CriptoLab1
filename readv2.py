import sys
from scapy.all import rdpcap, ICMP, Raw

# Palabras comunes en español para detectar el mensaje más probable
PALABRAS_COMUNES = [
    "de", "en", "la", "el", "y", "a", "que", "es", "un", "una",
    "los", "las", "por", "con", "se", "su", "al", "del", "este",
    "para", "como", "más", "pero", "sus", "le", "ya", "fue",
    "criptografia", "seguridad", "redes", "red", "datos"
]

GREEN = "\033[92m"
RESET = "\033[0m"

def descifrar_cesar(texto, desplazamiento):
    resultado = ""
    for char in texto:
        if char.isalpha():
            base = ord('a') if char.islower() else ord('A')
            resultado += chr((ord(char) - base - desplazamiento) % 26 + base)
        else:
            resultado += char
    return resultado

def puntaje_mensaje(texto):
    texto_lower = texto.lower()
    return sum(1 for palabra in PALABRAS_COMUNES if palabra in texto_lower)

def extraer_mensaje_pcap(pcap_file):
    paquetes = rdpcap(pcap_file)
    mensaje = ""
    for pkt in paquetes:
        if pkt.haslayer(ICMP) and pkt[ICMP].type == 8:  # ICMP Echo Request
            if pkt.haslayer(Raw):
                data = bytes(pkt[Raw].load)
                # El carácter está en el offset 8 (primer byte después del timestamp)
                if len(data) > 8:
                    char = chr(data[8])
                    mensaje += char
    return mensaje

def main():
    if len(sys.argv) < 2:
        print("Uso: sudo python3 readv2.py cesar.pcapng")
        sys.exit(1)

    pcap_file = sys.argv[1]
    mensaje_capturado = extraer_mensaje_pcap(pcap_file)

    if not mensaje_capturado:
        print("No se encontraron mensajes ocultos en el tráfico ICMP.")
        sys.exit(1)

    # Probar los 26 desplazamientos
    candidatos = []
    for desp in range(26):
        descifrado = descifrar_cesar(mensaje_capturado, desp)
        puntaje = puntaje_mensaje(descifrado)
        candidatos.append((desp, descifrado, puntaje))

    mejor = max(candidatos, key=lambda x: x[2])

    print(f"\nMensaje capturado: {mensaje_capturado}\n")
    print(f"{'Desp':<6} {'Mensaje descifrado'}")
    print("-" * 60)
    for desp, descifrado, _ in candidatos:
        if desp == mejor[0]:
            print(f"{GREEN}{desp:<6} {descifrado}{RESET}")
        else:
            print(f"{desp:<6} {descifrado}")

if __name__ == "__main__":
    main()
