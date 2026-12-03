#!/usr/bin/env python3
"""Gera adm-dados.js: as entrevistas das cooperativas, criptografadas com a senha da área ADM.

Uso (na pasta do projeto):
    python3 ferramentas/gerar_adm.py

Lê todos os CSVs baixados do formulário (botão "Baixar planilha") que estiverem
em dados/ e nas subpastas. Linhas repetidas são ignoradas. Depois pede a senha
e grava adm-dados.js. A senha não fica salva em lugar nenhum: é ela que abre os
dados na página adm.html (mesma lógica do projeto PESQUISA-SWOT).
Precisa do pacote "cryptography" (pip install cryptography).
"""
import base64, csv, datetime, getpass, glob, io, json, os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ITER = 600_000
RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REL = {'Ajuda': 'a', 'Neutra': 'n', 'Atrapalha': 'r'}


def ler(caminho):
    with io.open(caminho, encoding='utf-8-sig', newline='') as f:
        return list(csv.DictReader(f, delimiter=';'))


def main():
    coop, vistos = [], set()
    arquivos = sorted(glob.glob(os.path.join(RAIZ, 'dados', '**', '*.csv'), recursive=True))
    for arq in arquivos:
        for r in ler(arq):
            r = {k.strip(): (v or '').strip() for k, v in r.items() if k}
            if not r.get('Cooperativa') or not r.get('Ator'):
                continue
            chave = json.dumps(r, sort_keys=True, ensure_ascii=False)
            if chave in vistos:
                continue
            vistos.add(chave)
            coop.append({'coop': r['Cooperativa'], 'local': r.get('Município/UF', ''),
                         'nome': r.get('Entrevistado', ''), 'funcao': r.get('Função', ''), 'data': r.get('Data', ''),
                         'ator': r['Ator'], 'imp': int(r['Importância']), 'prox': int(r['Proximidade']),
                         'rel': REL.get(r.get('Relação', ''), 'n'), 'obs': r.get('Observação', '')})
    if not coop:
        print('Aviso: nenhum CSV com entrevistas em dados/. O arquivo será gerado vazio.')

    senha = os.environ.get('ADM_SENHA') or getpass.getpass('Senha da área ADM: ')
    dados = {'gerado': datetime.date.today().isoformat(), 'coop': coop}
    salt, iv = os.urandom(16), os.urandom(12)
    chave = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITER).derive(senha.encode())
    ct = AESGCM(chave).encrypt(iv, json.dumps(dados, ensure_ascii=False).encode(), None)
    b64 = lambda b: base64.b64encode(b).decode()
    saida = os.path.join(RAIZ, 'adm-dados.js')
    with open(saida, 'w', encoding='utf-8') as f:
        f.write('// Gerado por ferramentas/gerar_adm.py. Conteúdo criptografado (AES-GCM, chave PBKDF2-SHA256).\n')
        f.write('window.ADM_DADOS=' + json.dumps({'iter': ITER, 'salt': b64(salt), 'iv': b64(iv), 'ct': b64(ct)}) + ';\n')
    print(f'{len(arquivos)} CSV(s) lidos: {len(coop)} notas de cooperativas → {saida}')


if __name__ == '__main__':
    main()
