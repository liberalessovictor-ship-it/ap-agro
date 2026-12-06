"""
API — Plataforma de Agricultura de Precisão (item 1 + item 2 do roteiro)
Roda sobre o PostgreSQL/PostGIS já populado com os dados reais do GraxaimFrente.

Rodar localmente:
    uvicorn main:app --reload --port 8000

Docs interativas automáticas em /docs (Swagger) assim que estiver no ar.
"""
from fastapi import FastAPI, HTTPException, UploadFile, File, Form, Depends
from fastapi.middleware.cors import CORSMiddleware
import psycopg2
import psycopg2.extras
from contextlib import contextmanager
import os, re, io, csv
import pandas as pd
from pandas import isna as pd_isna
from shapely.geometry import shape as shp_shape

# Lê configuração do banco de variáveis de ambiente (com defaults para rodar localmente).
# Em produção (Supabase/Railway/Render/Neon), defina essas variáveis no painel do serviço.
DB = dict(
    host=os.getenv("DB_HOST", "localhost"),
    dbname=os.getenv("DB_NAME", "agriprecisao"),
    user=os.getenv("DB_USER", "postgres"),
    password=os.getenv("DB_PASSWORD", "agroprecisao"),
    port=os.getenv("DB_PORT", "5432"),
)

_APP_ARGS = dict(
    title="Agricultura de Precisão — API",
    description="Backend espacial (PostGIS) para talhões, amostras de solo, classificação e prescrições.",
    version="0.1.0",
)
try:
    # Versões novas do FastAPI trazem telemetria OpenTelemetry nativa; uma incompatibilidade nela
    # já derrubou todas as rotas com erro 500. Não usamos telemetria, então desligamos.
    app = FastAPI(**_APP_ARGS, telemetry={"tracing": False, "metrics": False, "logs": False})
except TypeError:     # versões antigas do FastAPI não têm esse parâmetro
    app = FastAPI(**_APP_ARGS)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


@contextmanager
def get_cursor():
    conn = psycopg2.connect(**DB)
    try:
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        yield cur
        conn.commit()
    finally:
        conn.close()


# ============================================================
# Autenticação (JWT) — login, cadastro, e isolamento de dados por usuário
# ============================================================
import bcrypt, jwt
from datetime import datetime, timedelta, timezone
from fastapi import Header
from pydantic import BaseModel

# Em produção, defina JWT_SECRET como variável de ambiente no Render — sem
# isso, qualquer um que veja o código-fonte poderia forjar tokens válidos.
JWT_SECRET = os.getenv("JWT_SECRET", "chave-de-desenvolvimento-troque-em-producao")
JWT_ALGO = "HS256"
JWT_EXPIRA_HORAS = 24 * 30  # 30 dias — app de uso contínuo, não uma sessão web de escritório


class RegistrarBody(BaseModel):
    nome: str
    email: str
    senha: str


class LoginBody(BaseModel):
    email: str
    senha: str


def _hash_senha(senha: str) -> str:
    return bcrypt.hashpw(senha.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def _checar_senha(senha: str, hash_salvo: str) -> bool:
    try:
        return bcrypt.checkpw(senha.encode("utf-8"), hash_salvo.encode("utf-8"))
    except (ValueError, TypeError):
        return False


def _criar_token(usuario_id: str) -> str:
    payload = {
        "sub": str(usuario_id),
        "exp": datetime.now(timezone.utc) + timedelta(hours=JWT_EXPIRA_HORAS),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGO)


def get_usuario_atual(authorization: str | None = Header(default=None)) -> str:
    """
    Dependency do FastAPI: exige um header 'Authorization: Bearer <token>'
    válido em toda rota que a usa, e devolve o id do usuário autenticado.
    """
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Não autenticado — faça login primeiro.")
    token = authorization.removeprefix("Bearer ").strip()
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGO])
    except jwt.ExpiredSignatureError:
        raise HTTPException(401, "Sessão expirada — faça login de novo.")
    except jwt.InvalidTokenError:
        raise HTTPException(401, "Token inválido — faça login de novo.")
    return payload["sub"]


def _dono_propriedade(cur, propriedade_id: str, usuario_id: str) -> bool:
    cur.execute("SELECT 1 FROM propriedades WHERE id = %s AND usuario_id = %s;", (propriedade_id, usuario_id))
    return cur.fetchone() is not None


def _dono_fazenda(cur, fazenda_id: str, usuario_id: str) -> bool:
    cur.execute("""SELECT 1 FROM fazendas f JOIN propriedades p ON p.id = f.propriedade_id
                   WHERE f.id = %s AND p.usuario_id = %s;""", (fazenda_id, usuario_id))
    return cur.fetchone() is not None


def _dono_talhao(cur, talhao_id: str, usuario_id: str) -> bool:
    cur.execute("""SELECT 1 FROM talhoes t JOIN fazendas f ON f.id = t.fazenda_id
                   JOIN propriedades p ON p.id = f.propriedade_id
                   WHERE t.id = %s AND p.usuario_id = %s;""", (talhao_id, usuario_id))
    return cur.fetchone() is not None


@app.post("/auth/registrar")
def registrar(body: RegistrarBody):
    with get_cursor() as cur:
        cur.execute("SELECT 1 FROM usuarios WHERE email = %s;", (body.email,))
        if cur.fetchone():
            raise HTTPException(400, "Já existe uma conta com esse e-mail.")
        cur.execute("""INSERT INTO usuarios (nome, email, senha_hash, papel)
                       VALUES (%s,%s,%s,'produtor') RETURNING id, nome, email;""",
                    (body.nome, body.email, _hash_senha(body.senha)))
        usuario = cur.fetchone()
    return {"access_token": _criar_token(usuario["id"]), "usuario": usuario}


@app.post("/auth/login")
def login(body: LoginBody):
    with get_cursor() as cur:
        cur.execute("SELECT id, nome, email, senha_hash FROM usuarios WHERE email = %s;", (body.email,))
        usuario = cur.fetchone()
    if not usuario or not _checar_senha(body.senha, usuario["senha_hash"]):
        raise HTTPException(401, "E-mail ou senha incorretos.")
    return {"access_token": _criar_token(usuario["id"]),
            "usuario": {"id": usuario["id"], "nome": usuario["nome"], "email": usuario["email"]}}


@app.get("/auth/eu")
def eu(usuario_id: str = Depends(get_usuario_atual)):
    with get_cursor() as cur:
        cur.execute("SELECT id, nome, email FROM usuarios WHERE id = %s;", (usuario_id,))
        usuario = cur.fetchone()
        if not usuario:
            raise HTTPException(401, "Usuário não encontrado.")
        return usuario


@app.get("/")
def root():
    return {"status": "ok", "service": "agricultura-precisao-api"}


@app.get("/propriedades")
def listar_propriedades(usuario_id: str = Depends(get_usuario_atual)):
    with get_cursor() as cur:
        cur.execute("""
            SELECT p.id, p.nome, p.produtor, p.municipio, p.estado,
                   count(DISTINCT t.id) AS n_talhoes
            FROM propriedades p
            LEFT JOIN fazendas f ON f.propriedade_id = p.id
            LEFT JOIN talhoes t ON t.fazenda_id = f.id
            WHERE p.usuario_id = %s
            GROUP BY p.id
            ORDER BY p.nome;
        """, (usuario_id,))
        return cur.fetchall()


@app.post("/propriedades")
def criar_propriedade(nome: str = Form(...), produtor: str = Form(""), municipio: str = Form(""),
                       estado: str = Form(""), usuario_id: str = Depends(get_usuario_atual)):
    with get_cursor() as cur:
        cur.execute("""INSERT INTO propriedades (usuario_id, nome, produtor, municipio, estado)
                       VALUES (%s,%s,%s,%s,%s) RETURNING id, nome;""",
                    (usuario_id, nome, produtor, municipio, estado))
        return cur.fetchone()


@app.post("/propriedades/{propriedade_id}/fazendas")
def criar_fazenda(propriedade_id: str, nome: str = Form(...), usuario_id: str = Depends(get_usuario_atual)):
    with get_cursor() as cur:
        if not _dono_propriedade(cur, propriedade_id, usuario_id):
            raise HTTPException(404, "Propriedade não encontrada.")
        cur.execute("""INSERT INTO fazendas (propriedade_id, nome) VALUES (%s,%s)
                       RETURNING id, nome;""", (propriedade_id, nome))
        return cur.fetchone()


@app.get("/propriedades/{propriedade_id}/fazendas")
def listar_fazendas(propriedade_id: str, usuario_id: str = Depends(get_usuario_atual)):
    with get_cursor() as cur:
        if not _dono_propriedade(cur, propriedade_id, usuario_id):
            raise HTTPException(404, "Propriedade não encontrada.")
        cur.execute("SELECT id, nome FROM fazendas WHERE propriedade_id = %s ORDER BY nome;", (propriedade_id,))
        return cur.fetchall()


@app.delete("/propriedades/{propriedade_id}")
def excluir_propriedade(propriedade_id: str, usuario_id: str = Depends(get_usuario_atual)):
    """
    Exclui a propriedade e TUDO que está embaixo dela (fazendas, talhões,
    safras, amostras, análises) — a cascata já está no schema (ON DELETE
    CASCADE). Operação irreversível; a confirmação é responsabilidade do
    front-end (o usuário digita o nome pra confirmar antes de chamar isso).
    """
    with get_cursor() as cur:
        if not _dono_propriedade(cur, propriedade_id, usuario_id):
            raise HTTPException(404, "Propriedade não encontrada.")
        cur.execute("""
            SELECT p.nome,
                   (SELECT count(*) FROM fazendas f WHERE f.propriedade_id = p.id) AS n_fazendas,
                   (SELECT count(*) FROM talhoes t JOIN fazendas f ON f.id=t.fazenda_id WHERE f.propriedade_id = p.id) AS n_talhoes,
                   (SELECT count(*) FROM amostras a JOIN talhoes t ON t.id=a.talhao_id JOIN fazendas f ON f.id=t.fazenda_id WHERE f.propriedade_id = p.id) AS n_amostras
            FROM propriedades p WHERE p.id = %s;
        """, (propriedade_id,))
        info = cur.fetchone()
        cur.execute("DELETE FROM propriedades WHERE id = %s;", (propriedade_id,))
        return {"excluido": True, **info}


def _parse_kml_polygon(kml_text: str):
    """Extrai o primeiro polígono <coordinates> de um KML e devolve WKT (lon lat, ...)."""
    m = re.search(r"<coordinates>(.*?)</coordinates>", kml_text, re.S)
    if not m:
        raise HTTPException(400, "KML sem tag <coordinates>.")
    pares = m.group(1).strip().split()
    coords = []
    for p in pares:
        partes = p.split(",")
        coords.append((float(partes[0]), float(partes[1])))
    return "POLYGON((" + ",".join(f"{lon} {lat}" for lon, lat in coords) + "))"


@app.post("/fazendas/{fazenda_id}/talhoes")
async def criar_talhao(fazenda_id: str, nome: str = Form(...), sistema_plantio: str = Form(""),
                        kml_file: UploadFile | None = File(None), geojson_polygon: str | None = Form(None),
                        usuario_id: str = Depends(get_usuario_atual)):
    """
    Cria um talhão a partir de um arquivo KML (upload) OU de um GeoJSON de
    polígono colado como texto (campo geojson_polygon, formato
    [[lon,lat],[lon,lat],...]). Suporta os dois caminhos citados no roteiro
    original (import de arquivo vs. desenho/colagem manual).
    """
    if kml_file is not None:
        content = (await kml_file.read()).decode("utf-8", errors="ignore")
        wkt = _parse_kml_polygon(content)
    elif geojson_polygon:
        import json as _json
        coords = _json.loads(geojson_polygon)
        wkt = "POLYGON((" + ",".join(f"{lon} {lat}" for lon, lat in coords) + "))"
    else:
        raise HTTPException(400, "Envie kml_file ou geojson_polygon.")

    with get_cursor() as cur:
        if not _dono_fazenda(cur, fazenda_id, usuario_id):
            raise HTTPException(404, "Fazenda não encontrada.")
        cur.execute("""INSERT INTO talhoes (fazenda_id, nome, geom, sistema_plantio)
                       VALUES (%s,%s, ST_GeomFromText(%s,4326), %s)
                       RETURNING id, nome, area_ha;""", (fazenda_id, nome, wkt, sistema_plantio))
        novo = cur.fetchone()
        cur.execute("""SELECT p.id AS propriedade_id,
                              (SELECT count(*) FROM talhoes t2 JOIN fazendas f2 ON f2.id = t2.fazenda_id
                               WHERE f2.propriedade_id = p.id) AS n_talhoes_propriedade
                       FROM fazendas f JOIN propriedades p ON p.id = f.propriedade_id
                       WHERE f.id = %s;""", (fazenda_id,))
        return {**novo, **cur.fetchone()}


@app.get("/talhoes")
def listar_talhoes(usuario_id: str = Depends(get_usuario_atual)):
    """Lista os talhões do usuário logado — alimenta o seletor de talhão do app."""
    with get_cursor() as cur:
        cur.execute("""
            SELECT t.id, t.nome, t.area_ha, f.nome AS fazenda, p.nome AS propriedade, p.id AS propriedade_id,
                   (SELECT count(*) FROM safras s WHERE s.talhao_id = t.id) AS n_safras,
                   (SELECT count(*) FROM amostras a WHERE a.talhao_id = t.id) AS n_amostras
            FROM talhoes t
            JOIN fazendas f ON f.id = t.fazenda_id
            JOIN propriedades p ON p.id = f.propriedade_id
            WHERE p.usuario_id = %s
            ORDER BY p.nome, f.nome, t.nome;
        """, (usuario_id,))
        return cur.fetchall()


@app.delete("/talhoes/{talhao_id}")
def excluir_talhao(talhao_id: str, usuario_id: str = Depends(get_usuario_atual)):
    """Exclui o talhão e tudo embaixo dele (safras, amostras, análises, prescrições)."""
    with get_cursor() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        cur.execute("""
            SELECT t.nome,
                   (SELECT count(*) FROM safras s WHERE s.talhao_id = t.id) AS n_safras,
                   (SELECT count(*) FROM amostras a WHERE a.talhao_id = t.id) AS n_amostras
            FROM talhoes t WHERE t.id = %s;
        """, (talhao_id,))
        info = cur.fetchone()
        cur.execute("DELETE FROM talhoes WHERE id = %s;", (talhao_id,))
        return {"excluido": True, **info}


@app.post("/talhoes/{talhao_id}/safras")
def criar_safra(talhao_id: str, nome: str = Form(...), cultura: str = Form(""),
                 cultivar: str = Form(""), produtividade_esperada: float | None = Form(None),
                 usuario_id: str = Depends(get_usuario_atual)):
    with get_cursor() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        cur.execute("""INSERT INTO safras (talhao_id, nome, cultura, cultivar, produtividade_esperada)
                       VALUES (%s,%s,%s,%s,%s) RETURNING id, nome, cultura;""",
                    (talhao_id, nome, cultura, cultivar, produtividade_esperada))
        return cur.fetchone()


@app.get("/talhoes/{talhao_id}/safras")
def listar_safras(talhao_id: str, usuario_id: str = Depends(get_usuario_atual)):
    with get_cursor() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        cur.execute("""
            SELECT s.id, s.nome, s.cultura, s.cultivar, s.produtividade_esperada,
                   (SELECT count(*) FROM amostras a WHERE a.safra_id = s.id) AS n_amostras
            FROM safras s WHERE s.talhao_id = %s ORDER BY s.data_inicio DESC NULLS LAST, s.nome DESC;
        """, (talhao_id,))
        return cur.fetchall()


@app.delete("/talhoes/{talhao_id}/safras/{safra_id}")
def excluir_safra(talhao_id: str, safra_id: str, usuario_id: str = Depends(get_usuario_atual)):
    """
    Exclui a safra E as amostras/análises associadas a ela. Por padrão o
    banco só desvincularia as amostras (ON DELETE SET NULL) em vez de
    apagá-las — aqui apagamos de propósito, porque uma safra "vazia" sem
    suas amostras não é útil pro usuário.
    """
    with get_cursor() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        cur.execute("SELECT nome FROM safras WHERE id = %s AND talhao_id = %s;", (safra_id, talhao_id))
        info = cur.fetchone()
        if not info:
            raise HTTPException(404, "Safra não encontrada neste talhão.")
        cur.execute("SELECT count(*) AS n FROM amostras WHERE safra_id = %s;", (safra_id,))
        n_amostras = cur.fetchone()["n"]
        cur.execute("DELETE FROM amostras WHERE safra_id = %s;", (safra_id,))
        cur.execute("DELETE FROM safras WHERE id = %s;", (safra_id,))
        return {"excluido": True, "nome": info["nome"], "n_amostras": n_amostras}


@app.post("/talhoes/{talhao_id}/safras/{safra_id}/amostras/importar")
async def importar_amostras_csv(talhao_id: str, safra_id: str, arquivo: UploadFile = File(...),
                                 col_numero: str = Form(...), col_lat: str = Form(...),
                                 col_lon: str = Form(...), col_prof: str | None = Form(None),
                                 usuario_id: str = Depends(get_usuario_atual)):
    """
    Importa amostras de um CSV "largo" (uma coluna por atributo — igual a um
    laudo de laboratório exportado em planilha). O chamador informa quais
    colunas são número do ponto / latitude / longitude; todas as demais
    colunas numéricas viram registros em analises_laboratoriais.
    """
    raw = (await arquivo.read()).decode("utf-8-sig", errors="ignore")
    reader = csv.DictReader(io.StringIO(raw))
    fieldnames = reader.fieldnames or []
    for req in (col_numero, col_lat, col_lon):
        if req not in fieldnames:
            raise HTTPException(400, f"Coluna '{req}' não encontrada no CSV. Colunas disponíveis: {fieldnames}")
    if len({col_numero, col_lat, col_lon}) < 3:
        raise HTTPException(400, "As colunas de número/latitude/longitude precisam ser diferentes entre si.")
    atributo_cols = [c for c in fieldnames if c not in (col_numero, col_lat, col_lon, col_prof)]

    n_amostras = n_analises = 0
    with get_cursor() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        for row in reader:
            try:
                lat = _parse_coord(row[col_lat])
                lon = _parse_coord(row[col_lon])
            except (TypeError, ValueError):
                continue
            prof = None
            if col_prof and row.get(col_prof):
                try:
                    prof = float(str(row[col_prof]).replace(",", "."))
                except ValueError:
                    prof = None
            cur.execute("""INSERT INTO amostras (talhao_id, safra_id, numero_ponto, geom, profundidade_cm)
                           VALUES (%s,%s,%s, ST_SetSRID(ST_MakePoint(%s,%s),4326), %s)
                           RETURNING id;""", (talhao_id, safra_id, str(row[col_numero]), lon, lat, prof or 20))
            amostra_id = cur.fetchone()["id"]
            n_amostras += 1
            for col in atributo_cols:
                val = row.get(col)
                if val in (None, ""):
                    continue
                try:
                    v = float(str(val).replace(",", "."))
                except ValueError:
                    continue
                cur.execute("""INSERT INTO analises_laboratoriais (amostra_id, atributo, valor)
                               VALUES (%s,%s,%s);""", (amostra_id, col, v))
                n_analises += 1
    return {"amostras_importadas": n_amostras, "resultados_importados": n_analises}


def _parse_coord(valor) -> float:
    """
    Converte um valor de latitude/longitude vindo de planilha em float,
    aceitando formatos comuns além do simples '-29.83': símbolo de grau
    ('-29.832714°'), aspas de minutos/segundos, letras de hemisfério
    (N/S/E/W, indicando negativo quando são S ou W) e vírgula decimal.
    Lança ValueError se não for parseável.
    """
    s = str(valor).strip()
    hemisferio_negativo = bool(re.search(r"[SsWw]\s*$", s))
    s = s.replace(",", ".")
    s = re.sub(r"[^0-9.\-eE]", "", s)
    if s in ("", "-", "."):
        raise ValueError(f"coordenada vazia após limpeza: {valor!r}")
    v = float(s)
    if hemisferio_negativo and v > 0:
        v = -v
    return v


def _ler_planilha_bruta(nome_arquivo: str, conteudo: bytes) -> "pd.DataFrame":
    """Lê CSV ou XLSX sem cabeçalho (grade crua), pra permitir detectar em
    qual linha estão os nomes das colunas — necessário porque laudos de
    laboratório costumam ter linhas de título/unidade antes dos dados."""
    import pandas as pd
    buf = io.BytesIO(conteudo)
    if nome_arquivo.lower().endswith((".xlsx", ".xls")):
        return pd.read_excel(buf, header=None)
    # tenta detectar separador (vírgula ou ponto-e-vírgula, comum em export BR)
    return pd.read_csv(buf, header=None, sep=None, engine="python")


def _detectar_linha_cabecalho(df_raw) -> int:
    """Procura, nas 10 primeiras linhas, a primeira que contenha uma célula
    com 'lat' e outra com 'lon' — heurística simples mas eficaz pra achar
    onde começam os nomes das colunas num laudo de laboratório real."""
    for i in range(min(10, len(df_raw))):
        vals = [str(v).strip().lower() for v in df_raw.iloc[i].tolist()]
        if any("lat" in v for v in vals) and any(("lon" in v or "long" in v) for v in vals):
            return i
    return 0


def _montar_tabela(df_raw, linha_cabecalho: int):
    """A partir da grade crua e da linha de cabeçalho (0-indexed), monta um
    DataFrame com nomes de coluna certos e detecta/pula uma eventual linha
    de unidades logo abaixo do cabeçalho (comum em laudos: 'mg/dm³', '%', etc.
    na linha seguinte ao nome da coluna).

    Detecção: compara quantas células são numéricas na linha logo após o
    cabeçalho vs. na linha seguinte a essa — uma linha de unidades tem bem
    menos células numéricas que uma linha de dados de verdade (checar só
    lat/lon não bastava, porque essas colunas não têm unidade e ficam em
    branco também na linha de unidades).
    """
    def n_numericas(row):
        n = 0
        for v in row:
            try:
                if str(v).strip() == "" or str(v).strip().lower() == "nan":
                    continue
                float(str(v).replace(",", "."))
                n += 1
            except (ValueError, TypeError):
                pass
        return n

    headers = df_raw.iloc[linha_cabecalho].astype(str).str.strip().tolist()
    corpo = df_raw.iloc[linha_cabecalho + 1:].reset_index(drop=True)

    linha_unidades = False
    unidades = {}
    if len(corpo) >= 2:
        n1, n2 = n_numericas(corpo.iloc[0]), n_numericas(corpo.iloc[1])
        if n2 > 0 and n1 <= n2 * 0.4:
            linha_unidades = True
            unidades = {h: str(v).strip() for h, v in zip(headers, corpo.iloc[0].tolist())
                        if str(v).strip() not in ("", "nan")}
            corpo = corpo.iloc[1:].reset_index(drop=True)

    corpo.columns = headers
    return corpo, linha_unidades, unidades


@app.post("/utils/preview_planilha")
async def preview_planilha(arquivo: UploadFile = File(...), linha_cabecalho: int | None = Form(None),
                            usuario_id: str = Depends(get_usuario_atual)):
    """
    Primeiro passo da importação de uma planilha de laboratório "crua" (sem
    precisar limpar antes): lê o arquivo, detecta (ou usa a linha indicada)
    onde estão os nomes das colunas, e devolve as colunas + uma prévia —
    o app usa isso pra montar as caixinhas de mapeamento (igual já faz com CSV),
    antes de você confirmar e importar de verdade.
    """
    conteudo = await arquivo.read()
    try:
        df_raw = _ler_planilha_bruta(arquivo.filename, conteudo)
    except Exception as e:
        raise HTTPException(400, f"Não consegui ler o arquivo: {e}")

    idx = (linha_cabecalho - 1) if linha_cabecalho else _detectar_linha_cabecalho(df_raw)
    if idx < 0 or idx >= len(df_raw):
        raise HTTPException(400, "Linha de cabeçalho fora do intervalo do arquivo.")
    data, pulou_unidades, _ = _montar_tabela(df_raw, idx)

    preview_rows = data.head(3).fillna("").astype(str).to_dict(orient="records")

    # Sugestão de quais colunas são atributos de solo de verdade (não metadado
    # tipo "Produtor"/"Código da Amostra"): fora do palpite óbvio (nome bate
    # com termos de metadado, ou o valor é igual em todas as linhas — típico
    # de campos como Produtor/Fazenda/Talhão/Data que não variam por amostra).
    metadado_termos = ["data", "codigo", "código", "produtor", "fazenda", "talhão", "talhao",
                       "barras", "amostra", "ponto", "latitude", "longitude", "profundidade"]
    sugestoes_atributo = []
    for c in data.columns:
        nome_l = str(c).lower()
        if any(t in nome_l for t in metadado_termos):
            continue
        valores = data[c].astype(str).str.strip()
        if valores.nunique(dropna=True) <= 1:
            continue
        sugestoes_atributo.append(str(c))

    return {
        "linha_cabecalho": idx + 1,
        "linha_unidades_detectada": pulou_unidades,
        "colunas": [str(c) for c in data.columns],
        "colunas_sugeridas_atributo": sugestoes_atributo,
        "n_linhas_dados": len(data),
        "preview": preview_rows,
    }


@app.post("/talhoes/{talhao_id}/safras/{safra_id}/amostras/importar_planilha")
async def importar_planilha(talhao_id: str, safra_id: str, arquivo: UploadFile = File(...),
                             linha_cabecalho: int = Form(...), col_numero: str = Form(...),
                             col_lat: str = Form(...), col_lon: str = Form(...),
                             col_prof: str | None = Form(None), colunas_atributo: str = Form(...),
                             usuario_id: str = Depends(get_usuario_atual)):
    """
    Segundo passo: com a linha de cabeçalho já confirmada, as colunas de
    localização mapeadas e a lista de quais colunas são atributos de solo
    de verdade (evita importar coisa como "Código da Amostra" como se fosse
    um nutriente), importa a planilha original do laboratório sem precisar
    convertê-la à mão antes. colunas_atributo é uma lista JSON de nomes.
    """
    import json as _json
    try:
        atributo_cols = _json.loads(colunas_atributo)
        assert isinstance(atributo_cols, list)
    except Exception:
        raise HTTPException(400, "colunas_atributo deve ser uma lista JSON de nomes de coluna.")

    conteudo = await arquivo.read()
    try:
        df_raw = _ler_planilha_bruta(arquivo.filename, conteudo)
    except Exception as e:
        raise HTTPException(400, f"Não consegui ler o arquivo: {e}")

    idx = linha_cabecalho - 1
    if idx < 0 or idx >= len(df_raw):
        raise HTTPException(400, "Linha de cabeçalho fora do intervalo do arquivo.")
    data, _, unidades = _montar_tabela(df_raw, idx)

    for req in (col_numero, col_lat, col_lon):
        if req not in data.columns:
            raise HTTPException(400, f"Coluna '{req}' não encontrada. Colunas disponíveis: {list(data.columns)}")
    if len({col_numero, col_lat, col_lon}) < 3:
        raise HTTPException(400, "As colunas de número/latitude/longitude precisam ser diferentes entre si.")
    atributo_cols = [c for c in atributo_cols if c in data.columns]

    n_amostras = n_analises = 0
    with get_cursor() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        for _, row in data.iterrows():
            try:
                lat = _parse_coord(row[col_lat])
                lon = _parse_coord(row[col_lon])
            except (TypeError, ValueError):
                continue
            if pd_isna(row[col_numero]):
                continue
            prof = None
            if col_prof and col_prof in data.columns and not pd_isna(row.get(col_prof)):
                try:
                    prof = float(str(row[col_prof]).replace(",", "."))
                except ValueError:
                    prof = None
            cur.execute("""INSERT INTO amostras (talhao_id, safra_id, numero_ponto, geom, profundidade_cm)
                           VALUES (%s,%s,%s, ST_SetSRID(ST_MakePoint(%s,%s),4326), %s)
                           RETURNING id;""", (talhao_id, safra_id, str(row[col_numero]).strip(), lon, lat, prof or 20))
            amostra_id = cur.fetchone()["id"]
            n_amostras += 1
            for col in atributo_cols:
                val = row.get(col)
                if pd_isna(val) or str(val).strip() == "":
                    continue
                try:
                    v = float(str(val).replace(",", "."))
                except ValueError:
                    continue
                cur.execute("""INSERT INTO analises_laboratoriais (amostra_id, atributo, valor, unidade)
                               VALUES (%s,%s,%s,%s);""", (amostra_id, str(col), v, unidades.get(col, "")))
                n_analises += 1
    return {"amostras_importadas": n_amostras, "resultados_importados": n_analises}


@app.get("/talhoes/{talhao_id}/safras/comparar")
def comparar_safras(talhao_id: str, safra_a: str, safra_b: str, atributo: str,
                     usuario_id: str = Depends(get_usuario_atual)):
    """Compara a média (e classe) de um atributo entre duas safras do mesmo talhão."""
    with get_cursor() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        def resumo(safra_id):
            cur.execute("""
                SELECT s.nome, AVG(al.valor) AS media, MIN(al.valor) AS minimo, MAX(al.valor) AS maximo,
                       COUNT(al.valor) AS n
                FROM safras s
                LEFT JOIN amostras a ON a.safra_id = s.id
                LEFT JOIN analises_laboratoriais al ON al.amostra_id = a.id AND al.atributo = %s
                WHERE s.id = %s
                GROUP BY s.nome;
            """, (atributo, safra_id))
            return cur.fetchone()
        ra, rb = resumo(safra_a), resumo(safra_b)
        if not ra or not rb:
            raise HTTPException(404, "Safra não encontrada.")
        return {"atributo": atributo, "safra_a": ra, "safra_b": rb}


@app.get("/talhoes/_first")
def get_primeiro_talhao(usuario_id: str = Depends(get_usuario_atual)):
    """
    Devolve o talhão mais antigo do usuário logado — evita que o front-end
    precise conhecer o UUID de antemão ao abrir o app pela primeira vez.
    """
    with get_cursor() as cur:
        cur.execute("""
            SELECT t.id, t.nome FROM talhoes t
            JOIN fazendas f ON f.id = t.fazenda_id
            JOIN propriedades p ON p.id = f.propriedade_id
            WHERE p.usuario_id = %s
            ORDER BY t.criado_em LIMIT 1;
        """, (usuario_id,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(404, "Você ainda não tem nenhum talhão cadastrado.")
        return row


@app.get("/talhoes/{talhao_id}")
def get_talhao(talhao_id: str, usuario_id: str = Depends(get_usuario_atual)):
    with get_cursor() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        cur.execute("""
            SELECT t.id, t.nome, t.area_ha, t.sistema_plantio,
                   ST_AsGeoJSON(t.geom)::json AS geometria,
                   f.nome AS fazenda, p.nome AS propriedade,
                   (SELECT count(*) FROM amostras a WHERE a.talhao_id = t.id) AS n_amostras
            FROM talhoes t
            JOIN fazendas f ON f.id = t.fazenda_id
            JOIN propriedades p ON p.id = f.propriedade_id
            WHERE t.id = %s;
        """, (talhao_id,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(404, "Talhão não encontrado")
        return row


@app.get("/talhoes/{talhao_id}/elementos")
def listar_elementos(talhao_id: str, usuario_id: str = Depends(get_usuario_atual)):
    """Lista os atributos de solo disponíveis para esse talhão (para popular um <select>)."""
    with get_cursor() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        cur.execute("""
            SELECT DISTINCT al.atributo, al.unidade
            FROM analises_laboratoriais al
            JOIN amostras a ON a.id = al.amostra_id
            WHERE a.talhao_id = %s
            ORDER BY al.atributo;
        """, (talhao_id,))
        return cur.fetchall()


@app.get("/talhoes/{talhao_id}/amostras")
def listar_amostras(talhao_id: str, atributo: str | None = None, usuario_id: str = Depends(get_usuario_atual)):
    """
    Amostras do talhão com geometria (GeoJSON), e opcionalmente o valor + classe
    de um atributo específico (join com regras_classificacao, origem Datafarm).
    Equivalente direto ao DATA.samples do protótipo HTML, mas vindo do banco.
    """
    with get_cursor() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        if atributo:
            cur.execute("""
                SELECT a.id, a.numero_ponto,
                       ST_X(a.geom) AS lon, ST_Y(a.geom) AS lat,
                       al.valor, al.unidade, rc.classe
                FROM amostras a
                LEFT JOIN analises_laboratoriais al
                    ON al.amostra_id = a.id AND al.atributo = %s
                LEFT JOIN mapa_atributos ma ON ma.atributo_laudo = %s
                LEFT JOIN regras_classificacao rc
                    ON rc.origem = 'Datafarm' AND rc.atributo = ma.atributo_classificacao
                    AND al.valor * COALESCE(ma.fator,1.0) >= COALESCE(rc.limite_inf, -1e9)
                    AND al.valor * COALESCE(ma.fator,1.0) <  COALESCE(rc.limite_sup, 1e9)
                WHERE a.talhao_id = %s
                ORDER BY a.numero_ponto::int;
            """, (atributo, atributo, talhao_id))
        else:
            cur.execute("""
                SELECT a.id, a.numero_ponto, ST_X(a.geom) AS lon, ST_Y(a.geom) AS lat
                FROM amostras a WHERE a.talhao_id = %s ORDER BY a.numero_ponto::int;
            """, (talhao_id,))
        return cur.fetchall()


@app.get("/talhoes/{talhao_id}/amostras/{amostra_id}")
def detalhe_amostra(talhao_id: str, amostra_id: str, usuario_id: str = Depends(get_usuario_atual)):
    """Todos os atributos de uma amostra específica — usado no popup de clique no mapa."""
    with get_cursor() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        cur.execute("""
            SELECT al.atributo, al.valor, al.unidade
            FROM analises_laboratoriais al
            WHERE al.amostra_id = %s
            ORDER BY al.atributo;
        """, (amostra_id,))
        resultados = cur.fetchall()
        if not resultados:
            raise HTTPException(404, "Amostra não encontrada ou sem análises")
        return {"amostra_id": amostra_id, "resultados": resultados}


def _resolve_safra_id(cur, talhao_id: str, safra_id: str | None):
    """Se safra_id não for informado, usa a safra mais recente do talhão
    (por nome, ex.: '2025/26' > '2024/25'), ou None se não houver nenhuma
    (caso de talhões antigos importados antes do conceito de safra existir)."""
    if safra_id:
        return safra_id
    cur.execute("SELECT id FROM safras WHERE talhao_id = %s ORDER BY nome DESC LIMIT 1;", (talhao_id,))
    row = cur.fetchone()
    return row["id"] if row else None


@app.get("/talhoes/{talhao_id}/app")
def dados_completos_app(talhao_id: str, safra_id: str | None = None, usuario_id: str = Depends(get_usuario_atual)):
    """
    Endpoint único que devolve tudo que o app-cliente (HTML) precisa numa
    chamada só: talhão, amostras com TODOS os atributos já classificados,
    e a geometria das zonas de Voronoi (calculada ao vivo pelo PostGIS via
    ST_VoronoiPolygons) já normalizada para desenho em SVG.
    Substitui os objetos DATA e GEO que antes estavam congelados no HTML.
    Se safra_id não for informado, usa a safra mais recente cadastrada
    (ou todas as amostras sem safra, em talhões antigos sem esse campo).
    """
    with get_cursor() as cur:
        # --- talhão ---
        cur.execute("""
            SELECT t.id, t.nome, t.area_ha, f.nome AS fazenda, p.nome AS propriedade, p.id AS propriedade_id,
                   ST_AsGeoJSON(t.geom)::json AS geometria
            FROM talhoes t
            JOIN fazendas f ON f.id = t.fazenda_id
            JOIN propriedades p ON p.id = f.propriedade_id
            WHERE t.id = %s AND p.usuario_id = %s;
        """, (talhao_id, usuario_id))
        talhao = cur.fetchone()
        if not talhao:
            raise HTTPException(404, "Talhão não encontrado")

        safra_id = _resolve_safra_id(cur, talhao_id, safra_id)
        safra_filtro = "AND a.safra_id = %s" if safra_id else ""
        params_amostras = (talhao_id, safra_id) if safra_id else (talhao_id,)

        # --- amostras + todos os atributos já classificados (join com mapa_atributos/regras) ---
        cur.execute(f"""
            SELECT a.id, a.numero_ponto, ST_X(a.geom) AS lon, ST_Y(a.geom) AS lat,
                   al.atributo, al.valor, al.unidade, rc.classe
            FROM amostras a
            JOIN analises_laboratoriais al ON al.amostra_id = a.id
            LEFT JOIN mapa_atributos ma ON ma.atributo_laudo = al.atributo
            LEFT JOIN regras_classificacao rc
                ON rc.origem = 'Datafarm' AND rc.atributo = ma.atributo_classificacao
                AND al.valor * COALESCE(ma.fator,1.0) >= COALESCE(rc.limite_inf, -1e9)
                AND al.valor * COALESCE(ma.fator,1.0) <  COALESCE(rc.limite_sup, 1e9)
            WHERE a.talhao_id = %s {safra_filtro}
            ORDER BY a.numero_ponto::int, al.atributo;
        """, params_amostras)
        rows = cur.fetchall()

        # --- zonas de Voronoi + área real (ha), calculadas no PostGIS ---
        cur.execute(f"""
            WITH pts AS (
                SELECT a.id AS amostra_id, a.numero_ponto, a.geom
                FROM amostras a WHERE a.talhao_id = %s {safra_filtro}
            ),
            mp AS ( SELECT ST_Collect(geom) AS g FROM pts ),
            vor AS ( SELECT (ST_Dump(ST_VoronoiPolygons(g))).geom AS cell FROM mp )
            SELECT p.amostra_id, p.numero_ponto,
                   ST_AsGeoJSON(ST_Intersection(v.cell, t.geom))::json AS zona,
                   ST_Area(ST_Intersection(v.cell, t.geom)::geography)/10000.0 AS area_ha
            FROM vor v
            JOIN talhoes t ON t.id = %s
            JOIN pts p ON ST_Contains(v.cell, p.geom)
            ORDER BY p.numero_ponto::int;
        """, params_amostras + (talhao_id,))
        zonas_raw = cur.fetchall()
        cur.execute(f"""
            SELECT DISTINCT al.atributo, al.unidade
            FROM analises_laboratoriais al
            JOIN amostras a ON a.id = al.amostra_id
            WHERE a.talhao_id = %s {safra_filtro};
        """, params_amostras)
        elements_meta_rows = cur.fetchall()

    # ---- montar "samples" (agrupando por amostra) ----
    samples_by_id = {}
    for r in rows:
        sid = r["numero_ponto"]
        if sid not in samples_by_id:
            samples_by_id[sid] = {"id": sid, "lat": r["lat"], "lon": r["lon"], "values": {}}
        samples_by_id[sid]["values"][r["atributo"]] = {
            "v": round(float(r["valor"]), 3), "classe": r["classe"]
        }
    for z in zonas_raw:
        if z["numero_ponto"] in samples_by_id:
            samples_by_id[z["numero_ponto"]]["area_ha"] = round(float(z["area_ha"]), 3)
    samples = [samples_by_id[k] for k in sorted(samples_by_id, key=lambda x: int(x))]

    elements_meta = {r["atributo"]: {"unidade": r["unidade"]} for r in elements_meta_rows}

    # ---- normalizar geometrias (lon/lat) para um viewBox SVG, igual ao protótipo ----
    field_coords = talhao["geometria"]["coordinates"][0]
    lons = [c[0] for c in field_coords]
    lats = [c[1] for c in field_coords]
    minx, maxx, miny, maxy = min(lons), max(lons), min(lats), max(lats)
    W, H = _viewbox(minx, maxx, miny, maxy)

    def norm(lon, lat):
        nx = (lon - minx) / (maxx - minx) * W
        ny = H - (lat - miny) / (maxy - miny) * H
        return [round(nx, 2), round(ny, 2)]

    field_norm = [norm(*c) for c in field_coords]
    zones_norm = []
    points_norm = []
    for s in samples:
        points_norm.append(norm(s["lon"], s["lat"]))
        z = next((z for z in zonas_raw if z["numero_ponto"] == s["id"]), None)
        ring = None
        if z and z["zona"] and z["zona"].get("coordinates"):
            geom = z["zona"]
            try:
                if geom["type"] == "Polygon" and geom["coordinates"] and len(geom["coordinates"][0]) >= 3:
                    ring = geom["coordinates"][0]
                elif geom["type"] == "MultiPolygon" and geom["coordinates"]:
                    # zona fragmentada (ex.: franja estreita do talhão) -> usa o fragmento de maior área
                    validos = [poly for poly in geom["coordinates"] if poly and len(poly[0]) >= 3]
                    if validos:
                        biggest = max(validos, key=lambda poly: shp_shape({"type":"Polygon","coordinates":poly}).area)
                        ring = biggest[0]
            except (KeyError, IndexError, TypeError):
                ring = None  # geometria degenerada (poucas amostras/pontos colineares) -> zona não desenhada, mas API não quebra
        zones_norm.append([norm(*c) for c in ring] if ring else None)

    return {
        "talhao": {
            "nome": talhao["nome"], "fazenda": talhao["fazenda"], "propriedade": talhao["propriedade"], "propriedade_id": talhao["propriedade_id"],
            "area_ha": round(float(talhao["area_ha"]), 2), "n_amostras": len(samples),
        },
        "samples": samples,
        "elements_meta": elements_meta,
        "geo": {
            "viewBox": [0, 0, round(W, 1), round(H, 1)],
            "field": field_norm,
            "zones": zones_norm,
            "points": points_norm,
        },
    }


@app.post("/talhoes/{talhao_id}/recomendacao/calagem")
def recomendar_calagem(talhao_id: str, v2: float = 70, prnt: float = 90, prof: float = 20,
                        safra_id: str | None = None, usuario_id: str = Depends(get_usuario_atual)):
    """
    Método da saturação por bases — mesma fórmula do protótipo, mas calculada
    a partir dos dados reais no banco (V1 e CTC de cada amostra do talhão).
    """
    with get_cursor() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        safra_id = _resolve_safra_id(cur, talhao_id, safra_id)
        filtro = "AND a.safra_id = %s" if safra_id else ""
        params = (talhao_id, safra_id) if safra_id else (talhao_id,)
        cur.execute(f"""
            SELECT a.id, a.numero_ponto,
                   MAX(CASE WHEN al.atributo = 'Saturação por bases' THEN al.valor END) AS v1,
                   MAX(CASE WHEN al.atributo = 'Capac. de troca de cátions' THEN al.valor END) AS ctc
            FROM amostras a
            JOIN analises_laboratoriais al ON al.amostra_id = a.id
            WHERE a.talhao_id = %s {filtro}
            GROUP BY a.id, a.numero_ponto
            ORDER BY a.numero_ponto::int;
        """, params)
        rows = cur.fetchall()

    result = []
    for r in rows:
        if r["v1"] is None or r["ctc"] is None:
            result.append({**r, "dose_t_ha": None})
            continue
        nc = (v2 - float(r["v1"])) * float(r["ctc"]) / 100
        nc = max(0, nc) * (100 / prnt) * (prof / 20)
        result.append({**r, "dose_t_ha": round(nc, 3)})
    return {"parametros": {"v2": v2, "prnt": prnt, "prof": prof}, "amostras": result}


# ============================================================
# Exportação Shapefile — formato aceito por monitores agrícolas reais
# ============================================================
from pydantic import BaseModel
import shapefile as pyshp
import io, zipfile

class DoseZona(BaseModel):
    numero_ponto: str
    dose: float

class ExportShapefileBody(BaseModel):
    safra_id: str | None = None
    fonte: str = "prescricao"
    unidade: str = "kg/ha"
    doses: list[DoseZona]

# WKT padrão do GCS WGS84 — necessário pro .prj, senão o GIS/monitor não sabe
# em qual sistema de coordenadas o arquivo está.
WKT_WGS84 = (
    'GEOGCS["GCS_WGS_1984",DATUM["D_WGS_1984",SPHEROID["WGS_1984",6378137.0,298.257223563]],'
    'PRIMEM["Greenwich",0.0],UNIT["Degree",0.0174532925199433]]'
)

def _zonas_reais_wgs84(cur, talhao_id: str, safra_id: str | None):
    """Recalcula as zonas de Voronoi em coordenadas geográficas reais (lon/lat),
    sem normalização — usadas só para exportação, não para desenho em tela."""
    filtro = "AND a.safra_id = %s" if safra_id else ""
    params = (talhao_id, safra_id) if safra_id else (talhao_id,)
    cur.execute(f"""
        WITH pts AS (
            SELECT a.id AS amostra_id, a.numero_ponto, a.geom
            FROM amostras a WHERE a.talhao_id = %s {filtro}
        ),
        mp AS ( SELECT ST_Collect(geom) AS g FROM pts ),
        vor AS ( SELECT (ST_Dump(ST_VoronoiPolygons(g))).geom AS cell FROM mp )
        SELECT p.numero_ponto,
               ST_AsGeoJSON(ST_Intersection(v.cell, t.geom))::json AS zona
        FROM vor v
        JOIN talhoes t ON t.id = %s
        JOIN pts p ON ST_Contains(v.cell, p.geom)
        ORDER BY p.numero_ponto::int;
    """, params + (talhao_id,))
    return cur.fetchall()

def _maior_anel(geom):
    """Extrai o anel externo de um Polygon, ou o maior fragmento de um MultiPolygon
    (mesma lógica de robustez usada no endpoint /app)."""
    if not geom or not geom.get("coordinates"):
        return None
    try:
        if geom["type"] == "Polygon" and len(geom["coordinates"][0]) >= 3:
            return geom["coordinates"][0]
        if geom["type"] == "MultiPolygon":
            validos = [poly for poly in geom["coordinates"] if poly and len(poly[0]) >= 3]
            if validos:
                biggest = max(validos, key=lambda poly: shp_shape({"type": "Polygon", "coordinates": poly}).area)
                return biggest[0]
    except (KeyError, IndexError, TypeError):
        return None
    return None


@app.post("/talhoes/{talhao_id}/exportacao/shapefile")
def exportar_shapefile(talhao_id: str, body: ExportShapefileBody, usuario_id: str = Depends(get_usuario_atual)):
    """
    Gera um Shapefile de prescrição (zonas de aplicação em polígono + dose)
    a partir das doses já calculadas no app (uma por amostra/zona), prontas
    pra importar em QGIS ou em monitores agrícolas que aceitam .shp.
    """
    dose_map = {d.numero_ponto: d.dose for d in body.doses}

    with get_cursor() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        cur.execute("SELECT nome FROM talhoes WHERE id = %s;", (talhao_id,))
        trow = cur.fetchone()
        if not trow:
            raise HTTPException(404, "Talhão não encontrado")
        zonas = _zonas_reais_wgs84(cur, talhao_id, body.safra_id)

    if not zonas:
        raise HTTPException(400, "Nenhuma zona encontrada para este talhão/safra.")

    shp_buf, shx_buf, dbf_buf = io.BytesIO(), io.BytesIO(), io.BytesIO()
    writer = pyshp.Writer(shp=shp_buf, shx=shx_buf, dbf=dbf_buf, shapeType=pyshp.POLYGON)
    writer.field("zona_id", "C", size=10)
    writer.field("dose", "N", decimal=2)
    writer.field("unidade", "C", size=10)
    writer.field("talhao", "C", size=60)
    writer.field("fonte", "C", size=30)

    n_gravadas = 0
    for z in zonas:
        anel = _maior_anel(z["zona"])
        if anel is None:
            continue
        dose = dose_map.get(z["numero_ponto"])
        if dose is None:
            continue
        # shapefile exige anel no sentido horário para polígonos externos
        writer.poly([anel])
        writer.record(
            zona_id=z["numero_ponto"], dose=round(float(dose), 2),
            unidade=body.unidade, talhao=trow["nome"], fonte=body.fonte,
        )
        n_gravadas += 1
    writer.close()

    if n_gravadas == 0:
        raise HTTPException(400, "Nenhuma zona com dose correspondente foi encontrada — confira o safra_id e os números de ponto enviados.")

    zip_buf = io.BytesIO()
    base = f"prescricao_{body.fonte}"
    with zipfile.ZipFile(zip_buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{base}.shp", shp_buf.getvalue())
        zf.writestr(f"{base}.shx", shx_buf.getvalue())
        zf.writestr(f"{base}.dbf", dbf_buf.getvalue())
        zf.writestr(f"{base}.prj", WKT_WGS84)
    zip_buf.seek(0)

    from fastapi.responses import Response
    return Response(
        content=zip_buf.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{base}.zip"'},
    )


# ============================================================
# Relevo — modelo digital de elevação (MDE) + curvas de nível
# ============================================================
# O modelo é uma GRADE REGULAR de altitudes cobrindo o talhão, guardada em talhoes.relevo.
# A superfície suave e as curvas de nível são desenhadas no app a partir dessa grade.
# Três jeitos de montar a grade:
#   1. Copernicus GLO-30 (automático): lê direto do repositório aberto da AWS (COG, sem chave).
#   2. SRTM 30 m via Open Topo Data: reserva, se o Copernicus não responder.
#   3. MDT importado pelo usuário: GeoTIFF (drone, topografia, órgão público) ou pontos X,Y,Z
#      em CSV/TXT/XYZ (telemetria RTK de máquina, levantamento a pé).
import math, time, tempfile, shutil, warnings, urllib.request, urllib.parse, urllib.error, json as _json_mod
import numpy as np
import shapely
import psycopg2.errors
from typing import Optional
from psycopg2.extras import Json
from shapely.geometry import Point
from shapely.prepared import prep

DEM_DATASET = "srtm30m"                      # Open Topo Data (reserva)
DEM_RESOLUCAO_BASE_M = 30.0
DEM_MAX_PONTOS_API = 1200                    # API pública: 100 pontos por chamada e 1 chamada por segundo
DEM_MAX_PONTOS = 80000                       # fontes locais (raster/pontos): sem limite de API
MDT_MAX_BYTES = 500 * 1024 * 1024
COPERNICUS_BASE = os.getenv("COPERNICUS_BASE_URL", "https://copernicus-dem-30m.s3.amazonaws.com")

AVISO_30M = ("Modelo de superfície de ~30 m (inclui copas de árvores e construções), com erro vertical de alguns metros. "
             "Serve para a forma geral do relevo; não use para dimensionar terraços ou drenagem. "
             "Para isso, importe um MDT de drone ou de topografia.")
AVISO_MDT = ("MDT importado: a precisão vertical é a do levantamento que gerou o arquivo. "
             "Se o arquivo for de superfície (MDS) em vez de terreno (MDT), copas e construções entram nas altitudes.")


# ---------- Grade ----------
def _escolher_espacamento(poly, esp0, max_pontos):
    """Menor espaçamento (m) >= esp0 que mantém a grade dentro de max_pontos células."""
    minx, miny, maxx, maxy = poly.bounds
    lat0 = (miny + maxy) / 2
    larg = (maxx - minx) * 111320.0 * math.cos(math.radians(lat0))
    alt = (maxy - miny) * 111320.0
    esp = max(esp0, math.sqrt(max(larg * alt, 1.0) / max_pontos))
    while ((larg / esp) + 4) * ((alt / esp) + 4) > max_pontos:
        esp *= 1.05
    return esp


def _montar_grade(poly, esp_m):
    """Grade regular (lon/lat) sobre o talhão + margem de 1,5 célula (a suavização precisa de vizinhos na borda).
    Devolve (definição da grade, dict de arrays com i, j, lat, lon, dentro) só das células dentro da margem."""
    lat0 = (poly.bounds[1] + poly.bounds[3]) / 2
    m_lat = 111320.0
    m_lon = 111320.0 * math.cos(math.radians(lat0))
    buf = poly.buffer(1.5 * esp_m / m_lat)
    bx0, by0, bx1, by1 = buf.bounds
    dlon, dlat = esp_m / m_lon, esp_m / m_lat
    nx = int(math.ceil((bx1 - bx0) / dlon)) + 1
    ny = int(math.ceil((by1 - by0) / dlat)) + 1
    I, J = np.meshgrid(np.arange(nx), np.arange(ny))
    LON, LAT = bx0 + I * dlon, by0 + J * dlat
    na_margem = shapely.contains_xy(buf, LON, LAT)
    dentro = shapely.contains_xy(poly, LON, LAT)
    sel = na_margem
    return ({"lon0": bx0, "lat0": by0, "dlon": dlon, "dlat": dlat, "nx": nx, "ny": ny},
            {"i": I[sel], "j": J[sel], "lat": LAT[sel], "lon": LON[sel], "dentro": dentro[sel]})


def _preencher_vazios(Z):
    """Células sem dado (fora da margem do talhão) recebem a média dos vizinhos já conhecidos,
    repetindo até cobrir a grade — só pra suavização ter o que ler nas bordas."""
    Z = Z.copy()
    for _ in range(max(Z.shape)):
        nan = np.isnan(Z)
        if not nan.any():
            break
        P = np.pad(Z, 1, constant_values=np.nan)
        pilha = np.stack([P[dj:dj + Z.shape[0], di:di + Z.shape[1]] for dj in range(3) for di in range(3)])
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            m = np.nanmean(pilha, axis=0)
        novos = nan & ~np.isnan(m)
        if not novos.any():
            break
        Z[novos] = m[novos]
    return Z


def _fechar_relevo(grade, pts, elev, esp, fonte, tipo, aviso, extra=None, cobertura_min=0.5):
    """Monta o dicionário que vai pra talhoes.relevo a partir das altitudes amostradas (NaN = sem dado)."""
    elev = np.asarray(elev, dtype=float)
    dentro = pts["dentro"]
    n_dentro = int(dentro.sum())
    validos_dentro = int((dentro & ~np.isnan(elev)).sum())
    cobertura = validos_dentro / n_dentro if n_dentro else 0.0
    if validos_dentro == 0 or cobertura < cobertura_min:
        raise HTTPException(422, f"A fonte de altitude cobre só {cobertura * 100:.0f}% do talhão — "
                                 "confira se o arquivo é da área certa e está georreferenciado.")
    Z = np.full((grade["ny"], grade["nx"]), np.nan)
    Z[pts["j"], pts["i"]] = elev
    Z = _preencher_vazios(Z)
    if np.isnan(Z).any():
        Z[np.isnan(Z)] = np.nanmean(Z)
    vals_dentro = elev[dentro & ~np.isnan(elev)]
    return {"fonte": fonte, "tipo": tipo, "aviso": aviso, "resolucao_m": round(float(esp), 1),
            "cobertura": round(cobertura, 3), "gerado_em": datetime.now(timezone.utc).isoformat(),
            "zmin": round(float(vals_dentro.min()), 2), "zmax": round(float(vals_dentro.max()), 2),
            **grade, **(extra or {}), "z": np.round(Z, 2).tolist()}


def _salvar_relevo(talhao_id, relevo):
    with get_cursor() as cur:
        try:
            cur.execute("UPDATE talhoes SET relevo = %s WHERE id = %s;", (Json(relevo), talhao_id))
        except psycopg2.errors.UndefinedColumn:
            raise HTTPException(409, "A coluna 'relevo' ainda não existe no banco. Rode no SQL Editor do Supabase: "
                                     "ALTER TABLE talhoes ADD COLUMN IF NOT EXISTS relevo JSONB;")


def _poligono_do_talhao(talhao_id, usuario_id):
    with get_cursor() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        cur.execute("SELECT ST_AsGeoJSON(geom)::json AS g FROM talhoes WHERE id = %s;", (talhao_id,))
        return shp_shape(cur.fetchone()["g"])
    # (a conexão fecha aqui: a parte lenta — rede, leitura de arquivo — roda sem segurá-la)


# ---------- Amostragem de raster (GeoTIFF local ou COG remoto) ----------
def _bilinear(arr, k, l):
    """Interpolação bilinear em arr (linhas x colunas) nas posições fracionárias k (coluna) e l (linha).
    Vizinhos sem dado (NaN) ficam de fora da média; se sobrar menos da metade do peso, devolve NaN."""
    h, w = arr.shape
    out = np.full(k.shape, np.nan)
    ok = (k >= -0.5) & (k <= w - 0.5) & (l >= -0.5) & (l <= h - 0.5)
    if not ok.any():
        return out
    kk, ll = k[ok], l[ok]
    k0, l0 = np.floor(kk).astype(int), np.floor(ll).astype(int)
    fk, fl = kk - k0, ll - l0
    k0c, k1c = np.clip(k0, 0, w - 1), np.clip(k0 + 1, 0, w - 1)
    l0c, l1c = np.clip(l0, 0, h - 1), np.clip(l0 + 1, 0, h - 1)
    vs = [arr[l0c, k0c], arr[l0c, k1c], arr[l1c, k0c], arr[l1c, k1c]]
    ws = [(1 - fk) * (1 - fl), fk * (1 - fl), (1 - fk) * fl, fk * fl]
    num = np.zeros(kk.shape)
    den = np.zeros(kk.shape)
    for v, wgt in zip(vs, ws):
        bom = ~np.isnan(v)
        num += np.where(bom, v, 0.0) * wgt
        den += np.where(bom, wgt, 0.0)
    with np.errstate(all="ignore"):
        res = np.where(den >= 0.5, num / den, np.nan)
    out[ok] = res
    return out


def _resolucao_nativa_m(ds, lat_ref):
    rx, ry = abs(ds.res[0]), abs(ds.res[1])
    if ds.crs.is_geographic:
        return min(rx * 111320.0 * math.cos(math.radians(lat_ref)), ry * 111320.0)
    try:
        fator = ds.crs.linear_units_factor[1]
    except Exception:
        fator = 1.0
    return min(rx, ry) * fator


def _abrir_raster(origem):
    import rasterio
    ds = rasterio.open(origem)
    if ds.crs is None:
        ds.close()
        raise ValueError("O arquivo não tem sistema de coordenadas (CRS). Exporte o MDT já georreferenciado.")
    return ds


def _amostrar_raster(ds, lats, lons, esp_m):
    """Altitude (NaN se não houver) do raster nos pontos lat/lon. Lê só a janela que cobre os pontos e,
    se o raster for bem mais fino que a grade (drone, por exemplo), reduz por média na leitura —
    memória fica limitada e o resultado é uma média local, não um pixel isolado."""
    from rasterio.windows import Window
    from rasterio.enums import Resampling
    from pyproj import Transformer
    lats, lons = np.asarray(lats, float), np.asarray(lons, float)
    if ds.crs.to_epsg() == 4326:
        xs, ys = lons, lats
    else:
        xs, ys = Transformer.from_crs(4326, ds.crs, always_xy=True).transform(lons, lats)
    cols, rows = ~ds.transform * (np.asarray(xs), np.asarray(ys))
    cmin, cmax = int(math.floor(cols.min())) - 2, int(math.ceil(cols.max())) + 2
    rmin, rmax = int(math.floor(rows.min())) - 2, int(math.ceil(rows.max())) + 2
    cmin, rmin = max(cmin, 0), max(rmin, 0)
    cmax, rmax = min(cmax, ds.width), min(rmax, ds.height)
    if cmax <= cmin or rmax <= rmin:
        return np.full(lats.shape, np.nan)
    w, h = cmax - cmin, rmax - rmin
    f = max(1, int((esp_m / 2.0) / max(_resolucao_nativa_m(ds, float(lats.mean())), 1e-6)))
    out_w, out_h = max(1, math.ceil(w / f)), max(1, math.ceil(h / f))
    arr = ds.read(1, window=Window(cmin, rmin, w, h), out_shape=(out_h, out_w),
                  resampling=Resampling.average, masked=True)
    arr = np.ma.filled(arr.astype("float32"), np.nan)
    arr[(arr < -1000) | (arr > 9000)] = np.nan       # nodata típico sem declaração (-9999, -32768, 3.4e38)
    sx, sy = w / out_w, h / out_h
    return _bilinear(arr, (cols - cmin) / sx - 0.5, (rows - rmin) / sy - 0.5)


# ---------- Fonte 1: Copernicus GLO-30 ----------
def _nome_tile_copernicus(lat_i, lon_i):
    return (f"Copernicus_DSM_COG_10_{'N' if lat_i >= 0 else 'S'}{abs(lat_i):02d}_00_"
            f"{'E' if lon_i >= 0 else 'W'}{abs(lon_i):03d}_00_DEM")


def _elev_copernicus(lats, lons, esp_m):
    import rasterio
    lats, lons = np.asarray(lats, float), np.asarray(lons, float)
    out = np.full(lats.shape, np.nan)
    li, lj = np.floor(lats).astype(int), np.floor(lons).astype(int)
    try:                                  # garante certificados HTTPS em imagens Docker enxutas
        import certifi
        ca = {"CURL_CA_BUNDLE": certifi.where()}
    except Exception:
        ca = {}
    with rasterio.Env(GDAL_DISABLE_READDIR_ON_OPEN="EMPTY_DIR", CPL_VSIL_CURL_ALLOWED_EXTENSIONS=".tif",
                      GDAL_HTTP_TIMEOUT="40", GDAL_HTTP_MAX_RETRY="3", GDAL_HTTP_RETRY_DELAY="2",
                      AWS_NO_SIGN_REQUEST="YES", **ca):
        for a, b in sorted({(int(x), int(y)) for x, y in zip(li, lj)}):
            nome = _nome_tile_copernicus(a, b)
            sel = (li == a) & (lj == b)
            ds = _abrir_raster(f"{COPERNICUS_BASE}/{nome}/{nome}.tif")
            try:
                out[sel] = _amostrar_raster(ds, lats[sel], lons[sel], esp_m)
            finally:
                ds.close()
    return out


# ---------- Fonte 2: SRTM via Open Topo Data (reserva) ----------
def _buscar_elevacoes(coords):
    """coords: lista de (lat, lon). Devolve a altitude (float ou None) de cada ponto, na mesma ordem."""
    out = []
    for ini in range(0, len(coords), 100):
        lote = coords[ini:ini + 100]
        locs = "|".join(f"{lat:.6f},{lon:.6f}" for lat, lon in lote)
        url = f"https://api.opentopodata.org/v1/{DEM_DATASET}?locations=" + urllib.parse.quote(locs, safe="|,.-")
        req = urllib.request.Request(url, headers={"User-Agent": "ap-agro-precisao/1.0"})
        dados = None
        for tentativa in range(3):
            try:
                with urllib.request.urlopen(req, timeout=25) as resp:
                    dados = _json_mod.loads(resp.read().decode("utf-8"))
                break
            except urllib.error.HTTPError as e:
                if e.code == 429 and tentativa < 2:
                    time.sleep(3)
                    continue
                raise
        if not dados or dados.get("status") != "OK":
            raise RuntimeError(f"resposta inesperada do serviço: {dados}")
        out.extend(r.get("elevation") for r in dados["results"])
        if ini + 100 < len(coords):
            time.sleep(1.1)
    return out


def _relevo_srtm(poly, aviso_extra=""):
    esp = _escolher_espacamento(poly, DEM_RESOLUCAO_BASE_M, DEM_MAX_PONTOS_API)
    grade, pts = _montar_grade(poly, esp)
    elevs = _buscar_elevacoes(list(zip(pts["lat"].tolist(), pts["lon"].tolist())))
    elev = np.array([np.nan if e is None else float(e) for e in elevs])
    return _fechar_relevo(grade, pts, elev, esp, "SRTM 30 m (Open Topo Data)", "srtm", (aviso_extra + " " + AVISO_30M).strip())


def _relevo_copernicus(poly):
    esp = _escolher_espacamento(poly, DEM_RESOLUCAO_BASE_M, DEM_MAX_PONTOS)
    grade, pts = _montar_grade(poly, esp)
    elev = _elev_copernicus(pts["lat"], pts["lon"], esp)
    return _fechar_relevo(grade, pts, elev, esp, "Copernicus GLO-30 (30 m)", "copernicus", AVISO_30M,
                          extra={"datum_vertical": "EGM2008"})


@app.post("/talhoes/{talhao_id}/relevo/gerar")
def gerar_relevo(talhao_id: str, fonte: str = "copernicus", usuario_id: str = Depends(get_usuario_atual)):
    """
    Gera (ou atualiza) o modelo de elevação do talhão a partir de dados públicos de ~30 m.
    fonte=copernicus (padrão) lê o Copernicus GLO-30; se ele não responder, cai no SRTM via Open Topo Data
    e avisa isso no próprio modelo. fonte=srtm usa direto o SRTM.
    """
    if fonte not in ("copernicus", "srtm"):
        raise HTTPException(422, "fonte deve ser 'copernicus' ou 'srtm'.")
    poly = _poligono_do_talhao(talhao_id, usuario_id)
    relevo, motivo = None, None
    if fonte == "copernicus":
        try:
            relevo = _relevo_copernicus(poly)
        except HTTPException:
            raise
        except Exception as e:
            motivo = f"{type(e).__name__}: {str(e)[:140]}"
    if relevo is None:
        try:
            aviso = f"O Copernicus não respondeu ({motivo}); usei o SRTM." if motivo else ""
            relevo = _relevo_srtm(poly, aviso)
        except HTTPException:
            raise
        except Exception as e:
            detalhe = f" Copernicus: {motivo}." if motivo else ""
            raise HTTPException(502, f"Não consegui buscar as altitudes nos serviços externos.{detalhe} SRTM: {e}")
    _salvar_relevo(talhao_id, relevo)
    return {"fonte": relevo["fonte"], "tipo": relevo["tipo"], "fallback": bool(motivo), "aviso": relevo["aviso"],
            "resolucao_m": relevo["resolucao_m"], "cobertura": relevo["cobertura"],
            "zmin": relevo["zmin"], "zmax": relevo["zmax"]}


# ---------- Fonte 3: MDT importado ----------
def _ler_pontos_xyz(caminho, poly, epsg):
    """Lê CSV/TXT/XYZ com colunas X,Y,Z. Devolve (lons, lats, zs, descrição do sistema de coordenadas)."""
    from pyproj import Transformer
    def _ler(header):
        return pd.read_csv(caminho, sep=None, engine="python", header=header, dtype=str)
    df = _ler(0)
    def _num(s):
        return pd.to_numeric(s.astype(str).str.strip().str.replace(",", ".", regex=False), errors="coerce")
    nomes = [str(c).strip().lower() for c in df.columns]
    if sum(_num(pd.Series([n])).notna().iloc[0] for n in nomes) >= 3:     # primeira linha já é número: sem cabeçalho
        df = _ler(None)
        nomes = list(range(df.shape[1]))
    def achar(cands):
        for c in cands:
            for i, n in enumerate(nomes):
                if n == c:
                    return i
        return None
    ix = achar(["x", "lon", "long", "longitude", "lng", "easting", "leste", "e"])
    iy = achar(["y", "lat", "latitude", "northing", "norte", "n"])
    iz = achar(["z", "alt", "altitude", "elev", "elevacao", "elevação", "elevation", "h", "height", "cota"])
    if None in (ix, iy, iz):
        if df.shape[1] < 3:
            raise HTTPException(422, "O arquivo precisa de 3 colunas: X (ou longitude), Y (ou latitude) e Z (altitude).")
        ix, iy, iz = 0, 1, 2   # sem nomes reconhecíveis: assume a ordem X, Y, Z
    x, y, z = _num(df.iloc[:, ix]), _num(df.iloc[:, iy]), _num(df.iloc[:, iz])
    bom = x.notna() & y.notna() & z.notna()
    x, y, z = x[bom].to_numpy(float), y[bom].to_numpy(float), z[bom].to_numpy(float)
    if len(x) < 10:
        raise HTTPException(422, f"Só consegui ler {len(x)} pontos válidos (X, Y, Z numéricos).")
    c = poly.centroid
    if epsg is None and np.all(np.abs(x) <= 180) and np.all(np.abs(y) <= 90):
        # graus: decide se é (lon, lat) ou (lat, lon) pela proximidade ao talhão
        if np.median(np.hypot(x - c.x, y - c.y)) <= 1.0:
            return x, y, z, "WGS84/SIRGAS (lon, lat)"
        if np.median(np.hypot(y - c.x, x - c.y)) <= 1.0:
            return y, x, z, "WGS84/SIRGAS (lat, lon — invertido)"
        raise HTTPException(422, "Os pontos estão em graus, mas longe deste talhão. Confira se são da área certa.")
    if epsg is None:
        zona = int((c.x + 180) // 6) + 1
        epsg = (32700 if c.y < 0 else 32600) + zona      # UTM WGS84 da zona do talhão
        origem = f"UTM zona {zona}{'S' if c.y < 0 else 'N'} (EPSG:{epsg}, assumido)"
    else:
        origem = f"EPSG:{epsg}"
    try:
        lon, lat = Transformer.from_crs(epsg, 4326, always_xy=True).transform(x, y)
    except Exception:
        raise HTTPException(422, f"EPSG:{epsg} inválido.")
    lon, lat = np.asarray(lon), np.asarray(lat)
    if np.median(np.hypot(lon - c.x, lat - c.y)) > 1.0 or not np.isfinite(lon).all():
        raise HTTPException(422, f"Os pontos não caem perto deste talhão no sistema {origem}. "
                                 "Informe o EPSG correto (ex.: 31982 para SIRGAS 2000 / UTM 22S).")
    return lon, lat, z, origem


def _relevo_de_pontos(poly, lon, lat, z, origem, esp_usuario):
    from scipy.interpolate import LinearNDInterpolator
    from scipy.spatial import cKDTree
    m_lat = 111320.0
    m_lon = 111320.0 * math.cos(math.radians(poly.centroid.y))
    px, py = lon * m_lon, lat * m_lat
    # só pontos perto do talhão (margem de 100 m) — o resto do arquivo não interessa
    pad = 100.0
    minx, miny, maxx, maxy = poly.bounds
    perto = (px >= minx * m_lon - pad) & (px <= maxx * m_lon + pad) & (py >= miny * m_lat - pad) & (py <= maxy * m_lat + pad)
    px, py, z = px[perto], py[perto], z[perto]
    if len(px) < 10:
        raise HTTPException(422, "Quase nenhum ponto do arquivo cai dentro ou perto do talhão.")
    area = poly.area * m_lon * m_lat
    esp = esp_usuario or max(2.0, math.sqrt(area / len(px)))
    esp = _escolher_espacamento(poly, esp, DEM_MAX_PONTOS)
    # arquivos enormes: mantém 1 ponto por célula de esp/2 (evita triangulação pesada sem perder forma)
    if len(px) > 300000:
        _, keep = np.unique(np.stack([np.round(px / (esp / 2)), np.round(py / (esp / 2))], axis=1), axis=0, return_index=True)
        px, py, z = px[keep], py[keep], z[keep]
    grade, pts = _montar_grade(poly, esp)
    gx, gy = pts["lon"] * m_lon, pts["lat"] * m_lat
    interp = LinearNDInterpolator(np.column_stack([px, py]), z)
    elev = np.asarray(interp(gx, gy), float)
    # não inventa relevo onde não há medição: descarta células longe de qualquer ponto
    dist, _ = cKDTree(np.column_stack([px, py])).query(np.column_stack([gx, gy]))
    elev[dist > max(4 * esp, 30.0)] = np.nan
    return _fechar_relevo(grade, pts, elev, esp, f"MDT importado — pontos ({len(px)} usados)", "mdt_pontos", AVISO_MDT,
                          extra={"sistema_entrada": origem, "n_pontos": int(len(px))})


@app.post("/talhoes/{talhao_id}/relevo/importar")
def importar_relevo(talhao_id: str, arquivo: UploadFile = File(...), epsg: Optional[int] = Form(None),
                    resolucao_m: Optional[float] = Form(None), usuario_id: str = Depends(get_usuario_atual)):
    """
    Monta o modelo de elevação a partir de um MDT do usuário.
    - GeoTIFF (.tif/.tiff): drone, topografia, órgão público. O sistema de coordenadas vem do próprio arquivo.
    - Pontos X,Y,Z (.csv/.txt/.xyz): telemetria RTK, levantamento a pé. Em graus (lon/lat) ou em UTM
      (informe o EPSG se não for a zona do talhão).
    resolucao_m (opcional) força o espaçamento da grade; por padrão usa a resolução do próprio arquivo.
    """
    poly = _poligono_do_talhao(talhao_id, usuario_id)
    nome = (arquivo.filename or "").lower()
    ext = nome.rsplit(".", 1)[-1] if "." in nome else ""
    if ext not in ("tif", "tiff", "csv", "txt", "xyz"):
        raise HTTPException(415, "Formato não suportado. Envie GeoTIFF (.tif) ou pontos X,Y,Z (.csv, .txt, .xyz).")
    if resolucao_m is not None and not (0.5 <= resolucao_m <= 100):
        raise HTTPException(422, "resolucao_m deve ficar entre 0,5 e 100 metros.")
    pasta = tempfile.mkdtemp(prefix="mdt_")
    try:
        caminho = os.path.join(pasta, "entrada." + ext)
        total = 0
        with open(caminho, "wb") as f:
            while True:
                bloco = arquivo.file.read(1024 * 1024)
                if not bloco:
                    break
                total += len(bloco)
                if total > MDT_MAX_BYTES:
                    raise HTTPException(413, "Arquivo maior que 500 MB. Recorte o MDT no talhão (com margem) ou reduza a resolução para 1–2 m.")
                f.write(bloco)
        if ext in ("tif", "tiff"):
            try:
                ds = _abrir_raster(caminho)
            except ValueError as e:
                raise HTTPException(422, str(e))
            except Exception as e:
                raise HTTPException(422, "Não consegui abrir o arquivo como GeoTIFF. Confira se ele não está corrompido "
                                         "e foi exportado como GeoTIFF (.tif) georreferenciado.")
            try:
                nativa = _resolucao_nativa_m(ds, poly.centroid.y)
                esp = _escolher_espacamento(poly, resolucao_m or max(nativa, 1.0), DEM_MAX_PONTOS)
                grade, pts = _montar_grade(poly, esp)
                elev = _amostrar_raster(ds, pts["lat"], pts["lon"], esp)
                crs = ds.crs.to_string()
            finally:
                ds.close()
            relevo = _fechar_relevo(grade, pts, elev, esp, f"MDT importado — GeoTIFF ({arquivo.filename})", "mdt_geotiff",
                                    AVISO_MDT, extra={"resolucao_origem_m": round(float(nativa), 2), "sistema_entrada": crs},
                                    cobertura_min=0.5)
        else:
            lon, lat, z, origem = _ler_pontos_xyz(caminho, poly, epsg)
            relevo = _relevo_de_pontos(poly, lon, lat, z, origem, resolucao_m)
    finally:
        shutil.rmtree(pasta, ignore_errors=True)
    _salvar_relevo(talhao_id, relevo)
    return {"fonte": relevo["fonte"], "tipo": relevo["tipo"], "aviso": relevo["aviso"], "resolucao_m": relevo["resolucao_m"],
            "cobertura": relevo["cobertura"], "zmin": relevo["zmin"], "zmax": relevo["zmax"]}


@app.get("/talhoes/{talhao_id}/relevo")
def obter_relevo(talhao_id: str, usuario_id: str = Depends(get_usuario_atual)):
    """Devolve a grade de altitudes já nas mesmas coordenadas de tela (viewBox) dos mapas do app."""
    with get_cursor() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        try:
            cur.execute("SELECT relevo, ST_AsGeoJSON(geom)::json AS g FROM talhoes WHERE id = %s;", (talhao_id,))
        except psycopg2.errors.UndefinedColumn:
            raise HTTPException(409, "A coluna 'relevo' ainda não existe no banco. Rode no SQL Editor do Supabase: "
                                     "ALTER TABLE talhoes ADD COLUMN IF NOT EXISTS relevo JSONB;")
        row = cur.fetchone()
    rel = row["relevo"]
    if not rel:
        return {"disponivel": False}

    anel = row["g"]["coordinates"][0]
    lons, lats = [c[0] for c in anel], [c[1] for c in anel]
    minx, maxx, miny, maxy = min(lons), max(lons), min(lats), max(lats)
    W, H = _viewbox(minx, maxx, miny, maxy)
    return {
        "disponivel": True, "fonte": rel["fonte"], "tipo": rel.get("tipo", "srtm"), "aviso": rel.get("aviso") or AVISO_30M,
        "cobertura": rel.get("cobertura"), "resolucao_origem_m": rel.get("resolucao_origem_m"),
        "resolucao_m": rel["resolucao_m"], "gerado_em": rel["gerado_em"],
        "zmin": rel["zmin"], "zmax": rel["zmax"], "nx": rel["nx"], "ny": rel["ny"], "z": rel["z"],
        "gx0": (rel["lon0"] - minx) / (maxx - minx) * W,
        "gdx": rel["dlon"] / (maxx - minx) * W,
        "gy0": H - (rel["lat0"] - miny) / (maxy - miny) * H,
        "gdy": -rel["dlat"] / (maxy - miny) * H,
    }


# ============================================================
# Mapa da propriedade — todos os talhões juntos, na posição real
# ============================================================
def _viewbox(minx, maxx, miny, maxy, W=1000.0):
    """Largura fixa de 1000 unidades de tela; altura proporcional ao tamanho REAL do terreno.
    1° de longitude é mais curto que 1° de latitude (cos da latitude) — sem essa correção
    os mapas saem achatados na vertical."""
    fx = math.cos(math.radians((miny + maxy) / 2))
    return W, W * (maxy - miny) / ((maxx - minx) * fx)


@app.get("/propriedades/{propriedade_id}/mapa")
def mapa_propriedade(propriedade_id: str, usuario_id: str = Depends(get_usuario_atual)):
    """
    Monta o mapa da propriedade a partir dos limites de todos os talhões dela. Não guarda nada:
    é calculado na hora, então já reflete qualquer talhão novo (ou excluído).
    """
    with get_cursor() as cur:
        if not _dono_propriedade(cur, propriedade_id, usuario_id):
            raise HTTPException(404, "Propriedade não encontrada.")
        cur.execute("SELECT id, nome FROM propriedades WHERE id = %s;", (propriedade_id,))
        prop = cur.fetchone()
        cur.execute("""
            SELECT t.id, t.nome, t.area_ha, f.nome AS fazenda,
                   (SELECT count(*) FROM safras s WHERE s.talhao_id = t.id) AS n_safras,
                   (SELECT count(*) FROM amostras a WHERE a.talhao_id = t.id) AS n_amostras,
                   ST_AsGeoJSON(t.geom)::json AS g
            FROM talhoes t JOIN fazendas f ON f.id = t.fazenda_id
            WHERE f.propriedade_id = %s
            ORDER BY f.nome, t.nome;
        """, (propriedade_id,))
        rows = cur.fetchall()
    if not rows:
        return {"propriedade": prop, "viewBox": None, "area_total_ha": 0, "talhoes": []}

    aneis = [r["g"]["coordinates"][0] for r in rows]
    lons = [c[0] for a in aneis for c in a]
    lats = [c[1] for a in aneis for c in a]
    minx, maxx, miny, maxy = min(lons), max(lons), min(lats), max(lats)
    W, H = _viewbox(minx, maxx, miny, maxy)

    def norm(c):
        return [round((c[0] - minx) / (maxx - minx) * W, 1), round(H - (c[1] - miny) / (maxy - miny) * H, 1)]

    talhoes = [{"id": r["id"], "nome": r["nome"], "fazenda": r["fazenda"], "area_ha": float(r["area_ha"]),
                "n_safras": r["n_safras"], "n_amostras": r["n_amostras"], "anel": [norm(c) for c in a]}
               for r, a in zip(rows, aneis)]
    return {"propriedade": prop, "viewBox": [0, 0, round(W, 1), round(H, 1)],
            "area_total_ha": round(sum(t["area_ha"] for t in talhoes), 2), "talhoes": talhoes}
