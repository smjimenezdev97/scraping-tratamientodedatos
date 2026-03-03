import requests
from bs4 import BeautifulSoup
import re
import json
import csv
from datetime import datetime
import os

print("=" * 60)
print("🔍 ANÁLISIS COMPLETO - QUICKHUSTLE.XYZ")
print("=" * 60)

# Configuración
url = "https://quickhustle.xyz"
headers = {
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
}

# Crear carpeta para resultados
carpeta = "resultados_quickhustle"
if not os.path.exists(carpeta):
    os.makedirs(carpeta)
    print(f"📁 Carpeta creada: {carpeta}")
else:
    print(f"📁 Usando carpeta existente: {carpeta}")

try:
    # 1. DESCARGAR PÁGINA
    print("\n📡 Descargando página...")
    respuesta = requests.get(url, headers=headers, timeout=10)
    
    print(f"    ├── Código: {respuesta.status_code}")
    print(f"    ├── Tamaño: {len(respuesta.text)} bytes")
    print(f"    ├── Servidor: {respuesta.headers.get('Server', 'N/A')}")
    
    # Guardar HTML
    with open(f'{carpeta}/01_pagina_completa.html', 'w', encoding='utf-8') as f:
        f.write(respuesta.text)
    print(f"    └── HTML guardado: 01_pagina_completa.html")
    
    # 2. ANALIZAR CON BEAUTIFULSOUP
    soup = BeautifulSoup(respuesta.text, 'html.parser')
    
    # 3. EXTRAER TÍTULO
    titulo = soup.find('title')
    if titulo:
        print(f"\n📌 Título: {titulo.text.strip()}")
    
    # ============================================
    # 4. EXTRAER COOKIES
    # ============================================
    print("\n🍪 Extrayendo cookies...")
    
    cookies_detalle = []
    for cookie in respuesta.cookies:
        cookies_detalle.append({
            'nombre': cookie.name,
            'valor': cookie.value,
            'dominio': cookie.domain,
            'path': cookie.path,
            'segura': cookie.secure,
            'http_only': cookie.has_nonstandard_attr('HttpOnly'),
            'expira': cookie.expires if cookie.expires else 'Sesión'
        })
    
    with open(f'{carpeta}/02_cookies.csv', 'w', newline='', encoding='utf-8-sig') as f:
        writer = csv.DictWriter(f, fieldnames=['nombre', 'valor', 'dominio', 'path', 'segura', 'http_only', 'expira'])
        writer.writeheader()
        writer.writerows(cookies_detalle)
    
    print(f"    └── Cookies encontradas: {len(cookies_detalle)}")
    
    # ============================================
    # 5. EXTRAER EMAILS
    # ============================================
    print("\n📧 Extrayendo emails...")
    emails = re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', respuesta.text)
    emails_unicos = list(set(emails))
    
    with open(f'{carpeta}/03_emails.csv', 'w', newline='', encoding='utf-8-sig') as f:
        writer = csv.writer(f)
        writer.writerow(['Email', 'Dominio'])
        for email in emails_unicos:
            if '@' in email:
                dominio = email.split('@')[1]
                writer.writerow([email, dominio])
    
    print(f"    └── Emails encontrados: {len(emails_unicos)}")
    
    # ============================================
    # 6. EXTRAER TELÉFONOS
    # ============================================
    print("\n📞 Extrayendo números de teléfono...")
    
    # Patrones para teléfonos (formato internacional y local)
    patrones_telefono = [
        r'\+\d{1,3}[-.\s]?\(?\d{1,4}\)?[-.\s]?\d{1,4}[-.\s]?\d{1,9}',  # Internacional
        r'\d{2,4}[-.\s]?\d{3,4}[-.\s]?\d{3,4}',  # Local con separadores
        r'\b\d{10}\b',  # 10 dígitos seguidos
        r'\(\d{3}\)[-.\s]?\d{3}[-.\s]?\d{4}'  # Formato (XXX) XXX-XXXX
    ]
    
    telefonos = []
    for patron in patrones_telefono:
        telefonos.extend(re.findall(patron, respuesta.text))
    
    telefonos_unicos = list(set(telefonos))
    
    with open(f'{carpeta}/04_telefonos.csv', 'w', newline='', encoding='utf-8-sig') as f:
        writer = csv.writer(f)
        writer.writerow(['Teléfono', 'Formato'])
        for tel in telefonos_unicos:
            formato = 'Internacional' if tel.startswith('+') else 'Local'
            writer.writerow([tel, formato])
    
    print(f"    └── Teléfonos encontrados: {len(telefonos_unicos)}")
    
    # ============================================
    # 7. EXTRAER TOKENS Y DATOS SENSIBLES
    # ============================================
    print("\n🔑 Buscando tokens y datos sensibles...")
    
    patrones_tokens = [
        (r'api[_-]?key["\']?\s*[:=]\s*["\']([^"\']+)["\']', 'API Key'),
        (r'secret["\']?\s*[:=]\s*["\']([^"\']+)["\']', 'Secret'),
        (r'token["\']?\s*[:=]\s*["\']([^"\']+)["\']', 'Token'),
        (r'bearer\s+([a-zA-Z0-9_\-\.]+)', 'Bearer Token'),
        (r'eyJ[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+', 'JWT Token'),
        (r'AKIA[0-9A-Z]{16}', 'AWS Key'),
        (r'-----BEGIN (RSA|DSA|EC) PRIVATE KEY-----', 'Private Key'),
        (r'password["\']?\s*[:=]\s*["\']([^"\']+)["\']', 'Password'),
        (r'user["\']?\s*[:=]\s*["\']([^"\']+)["\']', 'Username'),
        (r'auth["\']?\s*[:=]\s*["\']([^"\']+)["\']', 'Auth')
    ]
    
    tokens_encontrados = []
    
    # Buscar en el HTML
    for patron, tipo in patrones_tokens:
        matches = re.findall(patron, respuesta.text, re.IGNORECASE)
        for match in matches:
            tokens_encontrados.append({
                'tipo': tipo,
                'valor': match[:100] + ('...' if len(match) > 100 else ''),
                'longitud': len(match)
            })
    
    # Buscar en comentarios HTML
    comentarios = re.findall(r'<!--(.*?)-->', respuesta.text, re.DOTALL)
    for comentario in comentarios:
        if any(palabra in comentario.lower() for palabra in ['key', 'token', 'secret', 'password']):
            tokens_encontrados.append({
                'tipo': 'Comentario sensible',
                'valor': comentario[:200] + ('...' if len(comentario) > 200 else ''),
                'longitud': len(comentario)
            })
    
    with open(f'{carpeta}/05_tokens_sensibles.csv', 'w', newline='', encoding='utf-8-sig') as f:
        writer = csv.DictWriter(f, fieldnames=['tipo', 'valor', 'longitud'])
        writer.writeheader()
        writer.writerows(tokens_encontrados)
    
    print(f"    └── Tokens/datos sensibles: {len(tokens_encontrados)}")
    
    # ============================================
    # 8. EXTRAER ENLACES
    # ============================================
    print("\n🔗 Extrayendo enlaces...")
    enlaces = soup.find_all('a', href=True)
    
    with open(f'{carpeta}/06_enlaces.csv', 'w', newline='', encoding='utf-8-sig') as f:
        writer = csv.writer(f)
        writer.writerow(['Texto', 'URL', 'Tipo', 'URL Completa'])
        
        for enlace in enlaces[:100]:
            texto = enlace.text.strip()[:100] if enlace.text else "Sin texto"
            href = enlace['href']
            
            if href.startswith('http'):
                tipo = 'Externo'
                completa = href
            elif href.startswith('/'):
                tipo = 'Interno'
                completa = url + href
            elif href.startswith('#'):
                tipo = 'Ancla'
                completa = url + href
            else:
                tipo = 'Otro'
                completa = url + '/' + href if not href.startswith('http') else href
            
            writer.writerow([texto, href, tipo, completa])
    
    print(f"    └── Enlaces encontrados: {len(enlaces)}")
    
    # ============================================
    # 9. EXTRAER FORMULARIOS
    # ============================================
    print("\n📝 Extrayendo formularios...")
    formularios = soup.find_all('form')
    
    with open(f'{carpeta}/07_formularios.csv', 'w', newline='', encoding='utf-8-sig') as f:
        writer = csv.writer(f)
        writer.writerow(['Formulario', 'Action', 'Method', 'Campo', 'Tipo', 'Requerido', 'Es Sensible'])
        
        for i, form in enumerate(formularios, 1):
            action = form.get('action', 'N/A')
            method = form.get('method', 'GET').upper()
            
            inputs = form.find_all('input')
            for inp in inputs:
                nombre = inp.get('name', 'sin_nombre')
                tipo = inp.get('type', 'text')
                requerido = 'Sí' if inp.get('required') else 'No'
                
                es_sensible = 'No'
                if tipo == 'password':
                    es_sensible = 'Sí (Contraseña)'
                elif 'email' in nombre.lower():
                    es_sensible = 'Sí (Email)'
                elif 'card' in nombre.lower() or 'credit' in nombre.lower():
                    es_sensible = 'Sí (Tarjeta)'
                
                writer.writerow([i, action, method, nombre, tipo, requerido, es_sensible])
    
    print(f"    └── Formularios encontrados: {len(formularios)}")
    
    # ============================================
    # 10. EXTRAER SCRIPTS
    # ============================================
    print("\n📜 Extrayendo scripts...")
    scripts = soup.find_all('script', src=True)
    
    with open(f'{carpeta}/08_scripts.csv', 'w', newline='', encoding='utf-8-sig') as f:
        writer = csv.writer(f)
        writer.writerow(['URL Script', 'Tipo'])
        
        for script in scripts:
            src = script['src']
            tipo = 'Externo' if src.startswith('http') else 'Interno'
            writer.writerow([src, tipo])
    
    print(f"    └── Scripts encontrados: {len(scripts)}")
    
    # ============================================
    # 11. EXTRAER IMÁGENES
    # ============================================
    print("\n🖼️ Extrayendo imágenes...")
    imagenes = soup.find_all('img', src=True)
    
    with open(f'{carpeta}/09_imagenes.csv', 'w', newline='', encoding='utf-8-sig') as f:
        writer = csv.writer(f)
        writer.writerow(['URL Imagen', 'Texto Alternativo', 'Tipo'])
        
        for img in imagenes:
            src = img['src']
            alt = img.get('alt', 'Sin descripción')
            tipo = 'Externo' if src.startswith('http') else 'Interno'
            writer.writerow([src, alt, tipo])
    
    print(f"    └── Imágenes encontradas: {len(imagenes)}")
    
    # ============================================
    # 12. ANALIZAR VULNERABILIDADES
    # ============================================
    print("\n⚠️ Analizando vulnerabilidades...")
    
    vulnerabilidades = []
    
    # 1. Headers de seguridad faltantes
    headers_seguridad = {
        'X-Frame-Options': 'Protección contra clickjacking',
        'Content-Security-Policy': 'Protección contra XSS',
        'X-Content-Type-Options': 'Prevención de MIME sniffing',
        'Strict-Transport-Security': 'Forzar HTTPS',
        'X-XSS-Protection': 'Protección contra XSS',
        'Referrer-Policy': 'Control de referente'
    }
    
    for header, desc in headers_seguridad.items():
        if header not in respuesta.headers:
            vulnerabilidades.append({
                'tipo': 'Header faltante',
                'elemento': header,
                'descripcion': desc,
                'riesgo': 'Medio'
            })
    
    # 2. Cookies sin flags de seguridad
    for cookie in respuesta.cookies:
        if not cookie.secure:
            vulnerabilidades.append({
                'tipo': 'Cookie insegura',
                'elemento': cookie.name,
                'descripcion': 'Cookie sin flag Secure',
                'riesgo': 'Medio'
            })
        if not cookie.has_nonstandard_attr('HttpOnly'):
            vulnerabilidades.append({
                'tipo': 'Cookie insegura',
                'elemento': cookie.name,
                'descripcion': 'Cookie sin HttpOnly (accesible desde JS)',
                'riesgo': 'Medio'
            })
    
    # 3. Formularios sin HTTPS
    for form in formularios:
        action = form.get('action', '')
        if action.startswith('http:'):
            vulnerabilidades.append({
                'tipo': 'Formulario inseguro',
                'elemento': action,
                'descripcion': 'Formulario envía datos por HTTP',
                'riesgo': 'Alto'
            })
    
    # 4. Información de servidor expuesta
    if 'Server' in respuesta.headers:
        vulnerabilidades.append({
            'tipo': 'Información expuesta',
            'elemento': 'Server',
            'descripcion': f'Versión del servidor: {respuesta.headers["Server"]}',
            'riesgo': 'Bajo'
        })
    
    # 5. Posibles vulnerabilidades en comentarios
    for comentario in comentarios:
        palabras_riesgo = ['todo', 'fixme', 'hack', 'vulnerable', 'debug']
        if any(p in comentario.lower() for p in palabras_riesgo):
            vulnerabilidades.append({
                'tipo': 'Comentario sospechoso',
                'elemento': 'Comentario HTML',
                'descripcion': comentario[:100] + '...',
                'riesgo': 'Bajo'
            })
    
    # 6. Verificar si hay campos de contraseña
    if any(inp.get('type') == 'password' for form in formularios for inp in form.find_all('input')):
        # Verificar si el formulario usa HTTPS
        formulario_login = next((form for form in formularios if any(inp.get('type') == 'password' for inp in form.find_all('input'))), None)
        if formulario_login:
            action = formulario_login.get('action', '')
            if not action.startswith('https'):
                vulnerabilidades.append({
                    'tipo': 'Login inseguro',
                    'elemento': 'Formulario de login',
                    'descripcion': 'Formulario de login no usa HTTPS',
                    'riesgo': 'Alto'
                })
    
    with open(f'{carpeta}/10_vulnerabilidades.csv', 'w', newline='', encoding='utf-8-sig') as f:
        writer = csv.DictWriter(f, fieldnames=['tipo', 'elemento', 'descripcion', 'riesgo'])
        writer.writeheader()
        writer.writerows(vulnerabilidades)
    
    print(f"    └── Vulnerabilidades encontradas: {len(vulnerabilidades)}")
    
    # ============================================
    # 13. INFORMACIÓN GENERAL EN JSON
    # ============================================
    print("\n📦 Generando JSON con información general...")
    
    info_general = {
        'url': url,
        'fecha': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'status_code': respuesta.status_code,
        'servidor': respuesta.headers.get('Server', 'N/A'),
        'tamaño_bytes': len(respuesta.text),
        'titulo': titulo.text.strip() if titulo else 'N/A',
        'estadisticas': {
            'cookies': len(cookies_detalle),
            'emails': len(emails_unicos),
            'telefonos': len(telefonos_unicos),
            'tokens_sensibles': len(tokens_encontrados),
            'enlaces': len(enlaces),
            'formularios': len(formularios),
            'scripts': len(scripts),
            'imagenes': len(imagenes),
            'vulnerabilidades': len(vulnerabilidades)
        }
    }
    
    with open(f'{carpeta}/11_info_general.json', 'w', encoding='utf-8') as f:
        json.dump(info_general, f, indent=2, ensure_ascii=False)
    
    print(f"    └── JSON guardado: 11_info_general.json")
    
    # ============================================
    # 14. RESUMEN EN TXT
    # ============================================
    print("\n📄 Generando resumen final...")
    
    with open(f'{carpeta}/12_resumen_final.txt', 'w', encoding='utf-8') as f:
        f.write(f"""
==================================================
      RESUMEN COMPLETO - QUICKHUSTLE.XYZ
==================================================
Fecha: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
URL: {url}

📊 INFORMACIÓN DEL SERVIDOR
---------------------------
Código HTTP: {respuesta.status_code}
Servidor: {respuesta.headers.get('Server', 'N/A')}
Tamaño página: {len(respuesta.text):,} bytes
Título: {titulo.text.strip() if titulo else 'N/A'}

📋 DATOS EXTRAÍDOS
------------------
🍪 Cookies: {len(cookies_detalle)}
📧 Emails: {len(emails_unicos)}
📞 Teléfonos: {len(telefonos_unicos)}
🔑 Tokens/Datos sensibles: {len(tokens_encontrados)}
🔗 Enlaces: {len(enlaces)}
📝 Formularios: {len(formularios)}
📜 Scripts: {len(scripts)}
🖼️ Imágenes: {len(imagenes)}
⚠️ Vulnerabilidades: {len(vulnerabilidades)}

⚠️ VULNERABILIDADES DESTACADAS
-----------------------------
{chr(10).join([f'• {v["tipo"]}: {v["elemento"]} ({v["riesgo"]})' for v in vulnerabilidades[:10]])}

📁 ARCHIVOS GENERADOS
---------------------
01_pagina_completa.html - HTML original
02_cookies.csv - Cookies encontradas
03_emails.csv - Emails extraídos
04_telefonos.csv - Números de teléfono
05_tokens_sensibles.csv - Tokens y datos sensibles
06_enlaces.csv - Todos los enlaces
07_formularios.csv - Formularios detectados
08_scripts.csv - Scripts JavaScript
09_imagenes.csv - Imágenes de la página
10_vulnerabilidades.csv - Vulnerabilidades detectadas
11_info_general.json - Datos en formato JSON
12_resumen_final.txt - Este resumen

✅ ANÁLISIS COMPLETADO CON ÉXITO
==================================================
        """)
    
    print(f"    └── Resumen guardado: 12_resumen_final.txt")
    
    # ============================================
    # 15. MOSTRAR RESULTADOS EN PANTALLA
    # ============================================
    print("\n" + "=" * 60)
    print("✅ ANÁLISIS COMPLETADO CON ÉXITO")
    print("=" * 60)
    
    ruta_completa = os.path.abspath(carpeta)
    print(f"\n📁 Los archivos se guardaron en:")
    print(f"   {ruta_completa}")
    
    print(f"\n📊 RESUMEN RÁPIDO:")
    print(f"   • Cookies: {len(cookies_detalle)}")
    print(f"   • Emails: {len(emails_unicos)}")
    print(f"   • Teléfonos: {len(telefonos_unicos)}")
    print(f"   • Tokens: {len(tokens_encontrados)}")
    print(f"   • Enlaces: {len(enlaces)}")
    print(f"   • Formularios: {len(formularios)}")
    print(f"   • Scripts: {len(scripts)}")
    print(f"   • Imágenes: {len(imagenes)}")
    print(f"   • Vulnerabilidades: {len(vulnerabilidades)}")
    
    print(f"\n📋 Archivos generados: 12 archivos en total")

except requests.exceptions.ConnectionError:
    print("\n❌ Error: No se pudo conectar al sitio. Verifica tu conexión a internet.")
except Exception as e:
    print(f"\n❌ Error inesperado: {e}")
    import traceback
    traceback.print_exc()