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
    title="TERRANEXO — API de Agricultura de Precisão",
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


@app.exception_handler(Exception)
async def _erro_nao_tratado(request, exc):
    """Erro inesperado: devolve JSON com o cabeçalho CORS, para o app mostrar a mensagem
    (sem isso o navegador só vê 'Failed to fetch')."""
    import traceback, logging
    from fastapi.responses import JSONResponse
    logging.getLogger("terranexo").error("Erro não tratado em %s %s\n%s", request.method, request.url.path, traceback.format_exc())
    return JSONResponse(status_code=500, content={"detail": f"Erro interno no servidor ({type(exc).__name__}). Tente de novo; se continuar, avise o suporte."},
                        headers={"Access-Control-Allow-Origin": "*"})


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
    ctx = _ctx_usuario(payload["sub"])
    if ctx is None:
        raise HTTPException(401, "Usuário não encontrado — faça login de novo.")
    if not ctx.ativo:
        raise HTTPException(401, "Este usuário foi desativado pelo administrador da conta.")
    return ctx


# ============================================================
# Hierarquia de usuários — contas, perfis de acesso e alcance por produtor (migracoes/013)
# O dono da conta (quem se registrou) vê e edita tudo. Os membros que ele cadastra trabalham nos dados
# do dono: get_usuario_atual devolve o id do DONO (as consultas existentes continuam iguais), com o
# contexto do usuário logado pendurado no próprio texto (UsuarioCtx). A guarda HTTP (guarda_acesso, abaixo)
# confere em toda requisição a permissão do módulo (nenhum / ver / editar) e o alcance por produtor.
# ============================================================
import secrets as _secrets, time as _time_ctx

MODULOS_ACESSO = [
    # (chave, nome, grupo, o que cobre)
    ("dashboard", "Dashboard", "Geral", "Mapa geral dos talhões e culturas"),
    ("cadastro", "Produtores, propriedades e talhões", "Geral", "Criar, renomear, desenhar e excluir na lista lateral"),
    ("amostras", "Safras e amostras (laudos)", "Geral", "Safras do talhão, upload de laudos e planilhas, valores das amostras"),
    ("fertilidade", "Fertilidade (mapas e resumo)", "Agricultura de Precisão", "Resumo e Mapa de Fertilidade"),
    ("recomendacoes", "Calagem, diagnóstico e conversão", "Agricultura de Precisão", "Calagem, Diagnóstico (P, K, S, B) e Conversão p/ fertilizante"),
    ("prescricao", "Prescrições e taxa variável", "Agricultura de Precisão", "Prescrição, taxa variável de sementes, simulação econômica e exportação"),
    ("relevo", "Relevo", "Agricultura de Precisão", "Modelo de elevação, declividade e importação de MDT"),
    ("fisica", "Física do solo", "Solo", "Compactação, textura, densidade e água"),
    ("biologia", "Biologia do solo", "Solo", "BioAS, biomassa, carbono e indicadores de campo"),
    ("monitoramento", "Monitoramento", "Acompanhamento", "NDVI, mapas de colheita e análise foliar"),
    ("manejo", "Manejo", "Acompanhamento", "Operações realizadas e planejamento"),
    ("conservacao", "Conservação do solo", "Acompanhamento", "Terraceamento e semeadura em nível"),
    ("comparar", "Comparar mapas", "Saídas", "Comparação lado a lado e swipe"),
    ("relatorios", "Relatórios", "Saídas", "Montar e imprimir relatórios"),
    ("cadastros_basicos", "Cadastros básicos", "Configuração", "Safras, culturas, cultivares e insumos da conta"),
    ("configuracoes", "Equações de cálculo", "Configuração", "Equações de calagem, diagnóstico e pesos da taxa variável"),
    ("usuarios", "Usuários e permissões", "Configuração", "Cadastrar usuários, perfis e acessos"),
]
NIVEIS_ACESSO = {"nenhum": 0, "ver": 1, "editar": 2}
_TODOS_EDITAR = {m[0]: "editar" for m in MODULOS_ACESSO}
_TODOS_VER = {m[0]: "ver" for m in MODULOS_ACESSO}
PERFIS_PRONTOS = {
    "admin": ("Administrador", "Acesso total, inclusive usuários e permissões.", dict(_TODOS_EDITAR), "todos"),
    "tecnico": ("Técnico / agrônomo", "Trabalha em tudo dos produtores liberados; não mexe em usuários e só vê as equações.",
                {**_TODOS_EDITAR, "usuarios": "nenhum", "configuracoes": "ver", "cadastros_basicos": "ver"}, "selecionados"),
    "consultor": ("Consultor externo", "Só visualiza os produtores liberados; sem configurações nem usuários.",
                  {**_TODOS_VER, "usuarios": "nenhum", "configuracoes": "nenhum", "cadastros_basicos": "nenhum"}, "selecionados"),
    "produtor": ("Produtor (cliente)", "Visualiza mapas, recomendações e relatórios das próprias fazendas.",
                 {**_TODOS_VER, "usuarios": "nenhum", "configuracoes": "nenhum", "cadastros_basicos": "nenhum", "amostras": "ver"}, "selecionados"),
}


class UsuarioCtx(str):
    """Texto = id do dono dos dados (para as consultas). Atributos = quem está logado e o que pode."""
    real_id: str = ""
    nome: str = ""
    email: str = ""
    dono: bool = True             # dono da conta (administrador principal)
    ativo: bool = True
    trocar_senha: bool = False
    perm: dict = {}
    escopo: str = "todos"
    produtores: list | None = None   # None = todos os produtores da conta
    perfil_nome: str = ""


_CTX_CACHE: dict = {}


def _ctx_invalidar(uid=None):
    if uid is None:
        _CTX_CACHE.clear()
    else:
        _CTX_CACHE.pop(str(uid), None)


def _ctx_usuario(uid: str):
    """Contexto do usuário logado (cache de 20 s; invalidado quando o administrador muda algo)."""
    agora = _time_ctx.time()
    c = _CTX_CACHE.get(str(uid))
    if c and c[0] > agora:
        return c[1]
    with get_cursor() as cur:
        try:
            cur.execute("""SELECT u.id, u.nome, u.email, u.conta_id, u.ativo, u.trocar_senha, u.permissoes, u.escopo,
                                  pa.permissoes AS perfil_perm, pa.nome AS perfil_nome
                           FROM usuarios u LEFT JOIN perfis_acesso pa ON pa.id = u.perfil_id WHERE u.id = %s;""", (uid,))
            u = cur.fetchone()
        except (psycopg2.errors.UndefinedColumn, psycopg2.errors.UndefinedTable):      # migração 013 ainda não rodada: todos são donos da própria conta
            cur.connection.rollback()
            cur.execute("SELECT id, nome, email FROM usuarios WHERE id = %s;", (uid,))
            u = cur.fetchone()
            if u:
                u = {**u, "conta_id": None, "ativo": True, "trocar_senha": False, "permissoes": {}, "escopo": "todos", "perfil_perm": None, "perfil_nome": None}
        if not u:
            return None
        dono = u["conta_id"] is None
        ctx = UsuarioCtx(str(u["id"] if dono else u["conta_id"]))
        ctx.real_id, ctx.nome, ctx.email, ctx.dono = str(u["id"]), u["nome"], u["email"], dono
        ctx.ativo, ctx.trocar_senha = bool(u["ativo"]), bool(u["trocar_senha"])
        if dono:
            ctx.perm, ctx.escopo, ctx.produtores, ctx.perfil_nome = dict(_TODOS_EDITAR), "todos", None, "Dono da conta"
        else:
            perm = {m[0]: "nenhum" for m in MODULOS_ACESSO}
            perm.update({k: v for k, v in (u["perfil_perm"] or {}).items() if v in NIVEIS_ACESSO})
            perm.update({k: v for k, v in (u["permissoes"] or {}).items() if v in NIVEIS_ACESSO})
            ctx.perm, ctx.escopo, ctx.perfil_nome = perm, u["escopo"] or "todos", u["perfil_nome"] or "Personalizado"
            if ctx.escopo == "selecionados":
                cur.execute("SELECT propriedade_id FROM usuario_produtores WHERE usuario_id = %s;", (u["id"],))
                ctx.produtores = [str(r["propriedade_id"]) for r in cur.fetchall()]
            else:
                ctx.produtores = None
    _CTX_CACHE[str(uid)] = (agora + 20, ctx)
    return ctx


def _escopo_sql(usuario_id, alias="p"):
    """Trecho SQL + parâmetro para limitar consultas aos produtores liberados (vazio para quem vê todos)."""
    prods = getattr(usuario_id, "produtores", None)
    if prods is None:
        return "", ()
    return f" AND {alias}.id = ANY(%s::uuid[])", (prods,)


def _pode(ctx, modulo: str, nivel: str) -> bool:
    if ctx.dono:
        return True
    return NIVEIS_ACESSO.get(ctx.perm.get(modulo, "nenhum"), 0) >= NIVEIS_ACESSO[nivel]


# rotas → módulo. Leituras (GET e alguns POST que só calculam) pedem 'ver'; o resto pede 'editar'.
_UUID = r"[0-9a-fA-F-]{36}"
_POST_LEITURA = [r"/recomendacao/calagem$", r"/coordenadas/converter$", r"^/utils/", r"/colheita/previa$", r"/foliar/ler$",
                 r"/exportacao/shapefile$", r"/relevo/gerar$"]
_ROTAS_MODULO = [  # (regex, módulo, só_escrita) — a primeira que casar vale
    (r"^/conta(/|$)", "usuarios", False),
    (r"^/config/equacoes", "configuracoes", True),
    (r"^/cadastros", "cadastros_basicos", True),
    (r"^/propriedades/" + _UUID + r"/prescricoes", "prescricao", False),
    (r"^/(propriedades|fazendas)(/|$)", "cadastro", True),
    (r"^/talhoes/" + _UUID + r"/(safras|amostras)", "amostras", True),
    (r"^/talhoes/" + _UUID + r"/recomendacao", "recomendacoes", False),
    (r"^/talhoes/" + _UUID + r"/(prescricoes|sementes|exportacao)", "prescricao", False),
    (r"^/(prescricoes|sementes)/", "prescricao", False),
    (r"^/talhoes/" + _UUID + r"/relevo", "relevo", False),
    (r"^/talhoes/" + _UUID + r"/mdts", "conservacao", False),
    (r"^/mdts/", "conservacao", False),
    (r"^/talhoes/" + _UUID + r"/(terraceamento|semeadura-nivel)", "conservacao", False),
    (r"^/(terraceamento|semeadura-nivel)/", "conservacao", False),
    (r"^/talhoes/" + _UUID + r"/penetrometria", "fisica", False),
    (r"^/penetrometria/", "fisica", False),
    (r"^/talhoes/" + _UUID + r"/indicadores-campo", "biologia", False),
    (r"^/indicadores-campo/", "biologia", False),
    (r"^/talhoes/" + _UUID + r"/(ndvi|colheita|foliar)", "monitoramento", False),
    (r"^/(ndvi|colheita|foliar)/", "monitoramento", False),
    (r"^/talhoes/" + _UUID + r"/operacoes", "manejo", False),
    (r"^/operacoes/", "manejo", False),
    (r"^/talhoes/" + _UUID + r"$", "cadastro", True),
]
# quem pode ver relatórios, comparar mapas ou prescrever precisa ler os dados de outros módulos
_MODULOS_LEITORES = ("relatorios", "comparar", "prescricao")


def _modulo_rota(metodo: str, caminho: str):
    leitura = metodo in ("GET", "HEAD") or (metodo == "POST" and any(re.search(x, caminho) for x in _POST_LEITURA))
    if metodo == "POST" and re.search(r"/relevo/gerar$", caminho):
        leitura = False
    for rx, mod, so_escrita in _ROTAS_MODULO:
        if re.search(rx, caminho):
            if so_escrita and leitura:
                return None, "ver"
            return mod, "ver" if leitura else "editar"
    return None, "ver"


_TABELA_ROTA = {"terraceamento": "projetos_terraceamento", "semeadura-nivel": "projetos_semeadura_nivel", "sementes": "prescricoes_sementes",
                "prescricoes": "prescricoes", "operacoes": "operacoes", "ndvi": "ndvi_imagens", "colheita": "colheita_mapas",
                "foliar": "analises_foliares", "indicadores-campo": "indicadores_campo", "penetrometria": "penetrometria", "mdts": "mdts"}


def _produtor_da_rota(caminho: str):
    """Produtor (propriedades.id) do recurso da URL, ou None quando a rota não aponta para um."""
    m = re.match(r"^/propriedades/(" + _UUID + r")", caminho)
    if m:
        return m.group(1).lower()
    with get_cursor() as cur:
        m = re.match(r"^/fazendas/(" + _UUID + r")", caminho)
        if m:
            cur.execute("SELECT propriedade_id FROM fazendas WHERE id = %s;", (m.group(1),))
        else:
            m = re.match(r"^/talhoes/(" + _UUID + r")", caminho)
            if m:
                cur.execute("SELECT f.propriedade_id FROM talhoes t JOIN fazendas f ON f.id = t.fazenda_id WHERE t.id = %s;", (m.group(1),))
            else:
                m = re.match(r"^/([a-z-]+)/(" + _UUID + r")", caminho)
                if not m or m.group(1) not in _TABELA_ROTA:
                    return None
                cur.execute(f"""SELECT f.propriedade_id FROM {_TABELA_ROTA[m.group(1)]} x JOIN talhoes t ON t.id = x.talhao_id
                                JOIN fazendas f ON f.id = t.fazenda_id WHERE x.id = %s;""", (m.group(2),))
        r = cur.fetchone()
        return str(r["propriedade_id"]).lower() if r else None


from starlette.concurrency import run_in_threadpool as _rodar_thread
from fastapi.responses import JSONResponse as _JSONResp


def _negar(status: int, msg: str):
    return _JSONResp({"detail": msg}, status_code=status, headers={"Access-Control-Allow-Origin": "*"})


@app.middleware("http")
async def guarda_acesso(request, call_next):
    caminho, metodo = request.url.path, request.method
    auth = request.headers.get("authorization") or ""
    if metodo == "OPTIONS" or not auth.startswith("Bearer ") or caminho.startswith("/auth/") or caminho == "/":
        return await call_next(request)
    try:
        uid = jwt.decode(auth.removeprefix("Bearer ").strip(), JWT_SECRET, algorithms=[JWT_ALGO])["sub"]
    except Exception:
        return await call_next(request)          # a rota responde 401
    try:
        ctx = await _rodar_thread(_ctx_usuario, uid)
    except Exception:
        return await call_next(request)
    if ctx is None or not ctx.ativo:
        return _negar(401, "Este usuário foi desativado pelo administrador da conta.")
    if ctx.dono:
        return await call_next(request)
    if ctx.trocar_senha:
        return _negar(403, "Troque a senha provisória antes de continuar.")
    mod, nivel = _modulo_rota(metodo, caminho)
    if mod and not _pode(ctx, mod, nivel):
        if not (nivel == "ver" and mod != "usuarios" and any(_pode(ctx, m, "ver") for m in _MODULOS_LEITORES)):
            nome = next((m[1] for m in MODULOS_ACESSO if m[0] == mod), mod)
            return _negar(403, f"Seu usuário não tem permissão para {'alterar' if nivel == 'editar' else 'ver'}: {nome}.")
    if ctx.produtores is not None:
        try:
            prod = await _rodar_thread(_produtor_da_rota, caminho)
        except Exception:
            prod = None
        if prod is not None and prod not in {p.lower() for p in ctx.produtores}:
            return _negar(403, "Seu usuário não tem acesso a este produtor.")
    return await call_next(request)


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


# ---------- administração da conta: usuários e perfis ----------
CONTA_DICA_SQL = "A hierarquia de usuários ainda não está no banco. Rode migracoes/013_usuarios_permissoes.sql no SQL Editor do Supabase."


@contextmanager
def _cursor_conta():
    try:
        with get_cursor() as cur:
            yield cur
    except (psycopg2.errors.UndefinedTable, psycopg2.errors.UndefinedColumn):
        raise HTTPException(409, CONTA_DICA_SQL)


def _exigir_admin(ctx, nivel="editar"):
    if not _pode(ctx, "usuarios", nivel):
        raise HTTPException(403, "Só o administrador da conta pode gerenciar usuários e permissões.")


def _garantir_perfis(cur, conta_id):
    for chave, (nome, desc, perm, esc) in PERFIS_PRONTOS.items():
        cur.execute("SELECT 1 FROM perfis_acesso WHERE conta_id = %s AND sistema = %s;", (conta_id, chave))
        if not cur.fetchone():
            cur.execute("""INSERT INTO perfis_acesso (conta_id, nome, descricao, permissoes, escopo_padrao, sistema)
                           VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT (conta_id, nome) DO NOTHING;""", (conta_id, nome, desc, Json(perm), esc, chave))


def _senha_provisoria():
    alfa = "abcdefghjkmnpqrstuvwxyz23456789"
    return "".join(_secrets.choice(alfa) for _ in range(4)) + "-" + "".join(_secrets.choice(alfa) for _ in range(4))


def _limpa_perm(d):
    return {k: v for k, v in (d or {}).items() if k in _TODOS_EDITAR and v in NIVEIS_ACESSO}


class UsuarioContaBody(BaseModel):
    nome: str | None = None
    email: str | None = None
    perfil_id: str | None = None
    permissoes: dict | None = None
    escopo: str | None = None
    produtores: list[str] | None = None
    ativo: bool | None = None
    observacao: str | None = None
    senha: str | None = None


class PerfilBody(BaseModel):
    nome: str | None = None
    descricao: str | None = None
    permissoes: dict | None = None
    escopo_padrao: str | None = None


@app.get("/conta")
def conta_resumo(usuario_id: str = Depends(get_usuario_atual)):
    """Tudo que a tela de Usuários e permissões precisa: módulos, perfis, usuários e produtores da conta."""
    _exigir_admin(usuario_id, "ver")
    conta = str(usuario_id)
    with _cursor_conta() as cur:
        _garantir_perfis(cur, conta)
        cur.execute("SELECT id, nome, descricao, permissoes, escopo_padrao, sistema FROM perfis_acesso WHERE conta_id = %s ORDER BY sistema IS NULL, criado_em;", (conta,))
        perfis = cur.fetchall()
        cur.execute("""SELECT u.id, u.nome, u.email, u.conta_id IS NULL AS dono, u.perfil_id, u.permissoes, u.escopo, u.ativo, u.trocar_senha,
                              u.ultimo_acesso, u.observacao,
                              COALESCE((SELECT array_agg(up.propriedade_id::text) FROM usuario_produtores up WHERE up.usuario_id = u.id), '{}') AS produtores
                       FROM usuarios u WHERE u.id = %s OR u.conta_id = %s ORDER BY u.conta_id IS NOT NULL, lower(u.nome);""", (conta, conta))
        usuarios = cur.fetchall()
        cur.execute("SELECT id, nome, municipio, estado FROM propriedades WHERE usuario_id = %s ORDER BY lower(nome);", (conta,))
        produtores = cur.fetchall()
    return {"modulos": [{"chave": m[0], "nome": m[1], "grupo": m[2], "descricao": m[3]} for m in MODULOS_ACESSO],
            "perfis": perfis, "usuarios": usuarios, "produtores": produtores, "eu": usuario_id.real_id, "sou_dono": usuario_id.dono}


def _salvar_produtores(cur, uid, produtores, conta):
    cur.execute("DELETE FROM usuario_produtores WHERE usuario_id = %s;", (uid,))
    if produtores:
        cur.execute("SELECT id::text FROM propriedades WHERE usuario_id = %s AND id = ANY(%s::uuid[]);", (conta, produtores))
        for r in cur.fetchall():
            cur.execute("INSERT INTO usuario_produtores (usuario_id, propriedade_id) VALUES (%s,%s) ON CONFLICT DO NOTHING;", (uid, r["id"]))


@app.post("/conta/usuarios")
def conta_criar_usuario(body: UsuarioContaBody, usuario_id: str = Depends(get_usuario_atual)):
    _exigir_admin(usuario_id)
    conta = str(usuario_id)
    nome, email = (body.nome or "").strip(), (body.email or "").strip().lower()
    if not nome or not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
        raise HTTPException(400, "Informe o nome e um e-mail válido.")
    escopo = body.escopo if body.escopo in ("todos", "selecionados") else "selecionados"
    senha = (body.senha or "").strip() or _senha_provisoria()
    if len(senha) < 6:
        raise HTTPException(400, "A senha provisória precisa ter pelo menos 6 caracteres.")
    with _cursor_conta() as cur:
        cur.execute("SELECT 1 FROM usuarios WHERE lower(email) = %s;", (email,))
        if cur.fetchone():
            raise HTTPException(400, "Já existe um usuário com esse e-mail.")
        if body.perfil_id:
            cur.execute("SELECT 1 FROM perfis_acesso WHERE id = %s AND conta_id = %s;", (body.perfil_id, conta))
            if not cur.fetchone():
                raise HTTPException(400, "Perfil inválido.")
        cur.execute("""INSERT INTO usuarios (nome, email, senha_hash, papel, conta_id, perfil_id, permissoes, escopo, ativo, trocar_senha, observacao)
                       VALUES (%s,%s,%s,'membro',%s,%s,%s,%s,true,true,%s) RETURNING id, nome, email;""",
                    (nome[:120], email, _hash_senha(senha), conta, body.perfil_id, Json(_limpa_perm(body.permissoes)), escopo, (body.observacao or "")[:300]))
        novo = cur.fetchone()
        if escopo == "selecionados":
            _salvar_produtores(cur, novo["id"], body.produtores or [], conta)
    return {"usuario": novo, "senha_provisoria": senha}


def _membro_da_conta(cur, uid, conta):
    cur.execute("SELECT id, conta_id FROM usuarios WHERE id = %s AND (id = %s OR conta_id = %s);", (uid, conta, conta))
    r = cur.fetchone()
    if not r:
        raise HTTPException(404, "Usuário não encontrado nesta conta.")
    return r


@app.put("/conta/usuarios/{uid}")
def conta_salvar_usuario(uid: str, body: UsuarioContaBody, usuario_id: str = Depends(get_usuario_atual)):
    _exigir_admin(usuario_id)
    conta = str(usuario_id)
    d = body.model_dump(exclude_unset=True)
    with _cursor_conta() as cur:
        alvo = _membro_da_conta(cur, uid, conta)
        if alvo["conta_id"] is None:   # o dono da conta: só nome/observação
            d = {k: v for k, v in d.items() if k in ("nome", "observacao")}
        if str(uid) == usuario_id.real_id and ("ativo" in d or "permissoes" in d or "perfil_id" in d):
            raise HTTPException(400, "Você não pode alterar o seu próprio acesso.")
        sets, vals = [], []
        if "nome" in d:
            if not (d["nome"] or "").strip():
                raise HTTPException(400, "O nome não pode ficar vazio.")
            sets.append("nome = %s"); vals.append(d["nome"].strip()[:120])
        if "email" in d:
            em = (d["email"] or "").strip().lower()
            if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", em):
                raise HTTPException(400, "E-mail inválido.")
            cur.execute("SELECT 1 FROM usuarios WHERE lower(email) = %s AND id <> %s;", (em, uid))
            if cur.fetchone():
                raise HTTPException(400, "Já existe um usuário com esse e-mail.")
            sets.append("email = %s"); vals.append(em)
        if "perfil_id" in d:
            if d["perfil_id"]:
                cur.execute("SELECT 1 FROM perfis_acesso WHERE id = %s AND conta_id = %s;", (d["perfil_id"], conta))
                if not cur.fetchone():
                    raise HTTPException(400, "Perfil inválido.")
            sets.append("perfil_id = %s"); vals.append(d["perfil_id"] or None)
        if "permissoes" in d:
            sets.append("permissoes = %s"); vals.append(Json(_limpa_perm(d["permissoes"])))
        if "escopo" in d and d["escopo"] in ("todos", "selecionados"):
            sets.append("escopo = %s"); vals.append(d["escopo"])
        if "ativo" in d and d["ativo"] is not None:
            sets.append("ativo = %s"); vals.append(bool(d["ativo"]))
        if "observacao" in d:
            sets.append("observacao = %s"); vals.append((d["observacao"] or "")[:300])
        if sets:
            cur.execute(f"UPDATE usuarios SET {', '.join(sets)} WHERE id = %s;", (*vals, uid))
        if "produtores" in d and alvo["conta_id"] is not None:
            _salvar_produtores(cur, uid, d["produtores"] or [], conta)
    _ctx_invalidar(uid)
    return {"ok": True}


@app.post("/conta/usuarios/{uid}/senha")
def conta_nova_senha(uid: str, usuario_id: str = Depends(get_usuario_atual)):
    """Gera uma nova senha provisória (o usuário troca no próximo acesso)."""
    _exigir_admin(usuario_id)
    with _cursor_conta() as cur:
        alvo = _membro_da_conta(cur, uid, str(usuario_id))
        if alvo["conta_id"] is None:
            raise HTTPException(400, "A senha do dono da conta só pode ser trocada por ele mesmo.")
        senha = _senha_provisoria()
        cur.execute("UPDATE usuarios SET senha_hash = %s, trocar_senha = true WHERE id = %s;", (_hash_senha(senha), uid))
    _ctx_invalidar(uid)
    return {"senha_provisoria": senha}


@app.delete("/conta/usuarios/{uid}")
def conta_excluir_usuario(uid: str, usuario_id: str = Depends(get_usuario_atual)):
    _exigir_admin(usuario_id)
    with _cursor_conta() as cur:
        alvo = _membro_da_conta(cur, uid, str(usuario_id))
        if alvo["conta_id"] is None or str(uid) == usuario_id.real_id:
            raise HTTPException(400, "Não é possível excluir o dono da conta nem o próprio usuário.")
        cur.execute("DELETE FROM usuarios WHERE id = %s RETURNING nome;", (uid,))
        nome = cur.fetchone()["nome"]
    _ctx_invalidar(uid)
    return {"excluido": True, "nome": nome}


@app.post("/conta/perfis")
def conta_criar_perfil(body: PerfilBody, usuario_id: str = Depends(get_usuario_atual)):
    _exigir_admin(usuario_id)
    nome = (body.nome or "").strip()
    if not nome:
        raise HTTPException(400, "Dê um nome ao perfil.")
    with _cursor_conta() as cur:
        cur.execute("SELECT 1 FROM perfis_acesso WHERE conta_id = %s AND lower(nome) = lower(%s);", (str(usuario_id), nome))
        if cur.fetchone():
            raise HTTPException(400, "Já existe um perfil com esse nome.")
        cur.execute("""INSERT INTO perfis_acesso (conta_id, nome, descricao, permissoes, escopo_padrao) VALUES (%s,%s,%s,%s,%s)
                       RETURNING id, nome, descricao, permissoes, escopo_padrao, sistema;""",
                    (str(usuario_id), nome[:80], (body.descricao or "")[:300], Json(_limpa_perm(body.permissoes)),
                     body.escopo_padrao if body.escopo_padrao in ("todos", "selecionados") else "selecionados"))
        return cur.fetchone()


@app.put("/conta/perfis/{pid}")
def conta_salvar_perfil(pid: str, body: PerfilBody, usuario_id: str = Depends(get_usuario_atual)):
    _exigir_admin(usuario_id)
    d = body.model_dump(exclude_unset=True)
    with _cursor_conta() as cur:
        cur.execute("SELECT sistema FROM perfis_acesso WHERE id = %s AND conta_id = %s;", (pid, str(usuario_id)))
        pf = cur.fetchone()
        if not pf:
            raise HTTPException(404, "Perfil não encontrado.")
        sets, vals = [], []
        if "nome" in d:
            if not (d["nome"] or "").strip():
                raise HTTPException(400, "O nome não pode ficar vazio.")
            sets.append("nome = %s"); vals.append(d["nome"].strip()[:80])
        if "descricao" in d:
            sets.append("descricao = %s"); vals.append((d["descricao"] or "")[:300])
        if "permissoes" in d:
            sets.append("permissoes = %s"); vals.append(Json(_limpa_perm(d["permissoes"])))
        if "escopo_padrao" in d and d["escopo_padrao"] in ("todos", "selecionados"):
            sets.append("escopo_padrao = %s"); vals.append(d["escopo_padrao"])
        if sets:
            try:
                cur.execute(f"UPDATE perfis_acesso SET {', '.join(sets)} WHERE id = %s;", (*vals, pid))
            except psycopg2.errors.UniqueViolation:
                raise HTTPException(400, "Já existe um perfil com esse nome.")
    _ctx_invalidar()
    return {"ok": True}


@app.delete("/conta/perfis/{pid}")
def conta_excluir_perfil(pid: str, usuario_id: str = Depends(get_usuario_atual)):
    _exigir_admin(usuario_id)
    with _cursor_conta() as cur:
        cur.execute("SELECT sistema, nome FROM perfis_acesso WHERE id = %s AND conta_id = %s;", (pid, str(usuario_id)))
        pf = cur.fetchone()
        if not pf:
            raise HTTPException(404, "Perfil não encontrado.")
        if pf["sistema"]:
            raise HTTPException(400, "Os perfis prontos não podem ser excluídos (podem ser alterados).")
        cur.execute("SELECT count(*) AS n FROM usuarios WHERE perfil_id = %s;", (pid,))
        if cur.fetchone()["n"]:
            raise HTTPException(400, "Há usuários com este perfil. Troque o perfil deles antes de excluir.")
        cur.execute("DELETE FROM perfis_acesso WHERE id = %s;", (pid,))
    return {"excluido": True, "nome": pf["nome"]}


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
        cur.execute("SELECT id, nome, email, senha_hash FROM usuarios WHERE lower(email) = lower(%s);", (body.email.strip(),))
        usuario = cur.fetchone()
        if not usuario or not _checar_senha(body.senha, usuario["senha_hash"]):
            raise HTTPException(401, "E-mail ou senha incorretos.")
        ctx = _ctx_usuario(str(usuario["id"]))
        if ctx is not None and not ctx.ativo:
            raise HTTPException(401, "Este usuário foi desativado pelo administrador da conta.")
        try:
            cur.execute("UPDATE usuarios SET ultimo_acesso = now() WHERE id = %s;", (usuario["id"],))
        except psycopg2.Error:
            cur.connection.rollback()
    return {"access_token": _criar_token(usuario["id"]), "trocar_senha": bool(ctx and ctx.trocar_senha),
            "usuario": {"id": usuario["id"], "nome": usuario["nome"], "email": usuario["email"]}}


@app.get("/auth/eu")
def eu(usuario_id: str = Depends(get_usuario_atual)):
    c = usuario_id
    conta_nome = c.nome
    if not c.dono:
        with get_cursor() as cur:
            cur.execute("SELECT nome FROM usuarios WHERE id = %s;", (str(c),))
            r = cur.fetchone()
            conta_nome = r["nome"] if r else ""
    return {"id": c.real_id, "nome": c.nome, "email": c.email, "dono": c.dono, "conta_id": str(c), "conta_nome": conta_nome,
            "perfil": c.perfil_nome, "permissoes": c.perm, "escopo": c.escopo, "produtores": c.produtores,
            "trocar_senha": c.trocar_senha, "modulos": [{"chave": m[0], "nome": m[1], "grupo": m[2]} for m in MODULOS_ACESSO]}


class TrocarSenhaBody(BaseModel):
    senha_atual: str
    nova: str


@app.post("/auth/trocar-senha")
def trocar_senha(body: TrocarSenhaBody, usuario_id: str = Depends(get_usuario_atual)):
    if len(body.nova or "") < 6:
        raise HTTPException(400, "A nova senha precisa ter pelo menos 6 caracteres.")
    with get_cursor() as cur:
        cur.execute("SELECT senha_hash FROM usuarios WHERE id = %s;", (usuario_id.real_id,))
        u = cur.fetchone()
        if not u or not _checar_senha(body.senha_atual, u["senha_hash"]):
            raise HTTPException(400, "A senha atual não confere.")
        if body.nova == body.senha_atual:
            raise HTTPException(400, "A nova senha precisa ser diferente da atual.")
        try:
            cur.execute("UPDATE usuarios SET senha_hash = %s, trocar_senha = false WHERE id = %s;", (_hash_senha(body.nova), usuario_id.real_id))
        except psycopg2.errors.UndefinedColumn:
            cur.connection.rollback()
            cur.execute("UPDATE usuarios SET senha_hash = %s WHERE id = %s;", (_hash_senha(body.nova), usuario_id.real_id))
    _ctx_invalidar(usuario_id.real_id)
    return {"ok": True}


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
            WHERE p.usuario_id = %s""" + _escopo_sql(usuario_id)[0] + """
            GROUP BY p.id
            ORDER BY p.nome;
        """, (usuario_id, *_escopo_sql(usuario_id)[1]))
        return cur.fetchall()


@app.post("/propriedades")
def criar_propriedade(nome: str = Form(...), produtor: str = Form(""), municipio: str = Form(""),
                       estado: str = Form(""), usuario_id: str = Depends(get_usuario_atual)):
    with get_cursor() as cur:
        cur.execute("""INSERT INTO propriedades (usuario_id, nome, produtor, municipio, estado)
                       VALUES (%s,%s,%s,%s,%s) RETURNING id, nome;""",
                    (usuario_id, nome, produtor, municipio, estado))
        novo = cur.fetchone()
        if getattr(usuario_id, "produtores", None) is not None:   # membro com alcance limitado: o produtor que ele cria fica liberado para ele
            cur.execute("INSERT INTO usuario_produtores (usuario_id, propriedade_id) VALUES (%s,%s) ON CONFLICT DO NOTHING;", (usuario_id.real_id, novo["id"]))
            _ctx_invalidar(usuario_id.real_id)
        return novo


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


# ============================================================
# Navegador: Produtor → Propriedade → Talhão
# (no banco: propriedades = produtor, fazendas = propriedade)
# ============================================================
@app.get("/arvore")
def arvore(usuario_id: str = Depends(get_usuario_atual)):
    """Toda a hierarquia do usuário numa chamada só, para a lista lateral do app."""
    with get_cursor() as cur:
        cur.execute("""
            SELECT p.id AS pid, p.nome AS pnome, p.municipio, p.estado,
                   f.id AS fid, f.nome AS fnome,
                   t.id AS tid, t.nome AS tnome, t.area_ha,
                   (SELECT count(*) FROM amostras a WHERE a.talhao_id = t.id) AS n_amostras
            FROM propriedades p
            LEFT JOIN fazendas f ON f.propriedade_id = p.id
            LEFT JOIN talhoes t ON t.fazenda_id = f.id
            WHERE p.usuario_id = %s""" + _escopo_sql(usuario_id)[0] + """
            ORDER BY lower(p.nome), lower(f.nome), lower(t.nome);
        """, (usuario_id, *_escopo_sql(usuario_id)[1]))
        rows = cur.fetchall()
    produtores, idx_p, idx_f = [], {}, {}
    for r in rows:
        if r["pid"] not in idx_p:
            idx_p[r["pid"]] = {"id": r["pid"], "nome": r["pnome"], "municipio": r["municipio"] or "",
                               "estado": r["estado"] or "", "area_ha": 0.0, "propriedades": []}
            produtores.append(idx_p[r["pid"]])
        prod = idx_p[r["pid"]]
        if r["fid"] and r["fid"] not in idx_f:
            idx_f[r["fid"]] = {"id": r["fid"], "nome": r["fnome"], "area_ha": 0.0, "talhoes": []}
            prod["propriedades"].append(idx_f[r["fid"]])
        if r["tid"]:
            area = float(r["area_ha"] or 0)
            idx_f[r["fid"]]["talhoes"].append({"id": r["tid"], "nome": r["tnome"], "area_ha": round(area, 2),
                                               "n_amostras": r["n_amostras"]})
            idx_f[r["fid"]]["area_ha"] += area
            prod["area_ha"] += area
    for p_ in produtores:
        p_["area_ha"] = round(p_["area_ha"], 2)
        for f_ in p_["propriedades"]:
            f_["area_ha"] = round(f_["area_ha"], 2)
    return produtores


@app.get("/propriedades/{propriedade_id}/geojson")
def talhoes_geojson(propriedade_id: str, usuario_id: str = Depends(get_usuario_atual)):
    """
    Limites de todos os talhões do produtor (tabela propriedades) em GeoJSON (lon/lat),
    com a propriedade (tabela fazendas) de cada um — usado no Dashboard sobre imagem de satélite.
    """
    with get_cursor() as cur:
        if not _dono_propriedade(cur, propriedade_id, usuario_id):
            raise HTTPException(404, "Produtor não encontrado.")
        cur.execute("SELECT to_regclass('projetos_terraceamento') IS NOT NULL AS ok;")
        tem_terraco = cur.fetchone()["ok"]
        sub_terraco = ("(SELECT count(*) FROM projetos_terraceamento pt WHERE pt.talhao_id = t.id)"
                       if tem_terraco else "0")
        cur.execute(f"""
            SELECT t.id, t.nome, t.area_ha, f.id AS fazenda_id, f.nome AS fazenda,
                   (SELECT count(*) FROM safras s WHERE s.talhao_id = t.id) AS n_safras,
                   (SELECT count(*) FROM amostras a WHERE a.talhao_id = t.id) AS n_amostras,
                   {sub_terraco} AS n_terracos,
                   ST_AsGeoJSON(t.geom, 7)::json AS g
            FROM talhoes t JOIN fazendas f ON f.id = t.fazenda_id
            WHERE f.propriedade_id = %s AND t.geom IS NOT NULL
            ORDER BY lower(f.nome), lower(t.nome);
        """, (propriedade_id,))
        rows = cur.fetchall()
    return {"type": "FeatureCollection", "features": [
        {"type": "Feature", "geometry": r.pop("g"),
         "properties": {**r, "area_ha": round(float(r["area_ha"] or 0), 2)}} for r in rows]}


@app.patch("/propriedades/{propriedade_id}")
def editar_produtor(propriedade_id: str, nome: str | None = Form(None), municipio: str | None = Form(None),
                    estado: str | None = Form(None), usuario_id: str = Depends(get_usuario_atual)):
    """Edita o produtor (tabela propriedades)."""
    campos = {k: v.strip() for k, v in {"nome": nome, "municipio": municipio, "estado": estado}.items() if v is not None}
    if "nome" in campos and not campos["nome"]:
        raise HTTPException(400, "O nome não pode ficar vazio.")
    with get_cursor() as cur:
        if not _dono_propriedade(cur, propriedade_id, usuario_id):
            raise HTTPException(404, "Produtor não encontrado.")
        if campos:
            if "nome" in campos:
                campos["produtor"] = campos["nome"]
            sets = ", ".join(f"{k} = %s" for k in campos)
            cur.execute(f"UPDATE propriedades SET {sets} WHERE id = %s;", (*campos.values(), propriedade_id))
        cur.execute("SELECT id, nome, municipio, estado FROM propriedades WHERE id = %s;", (propriedade_id,))
        return cur.fetchone()


@app.patch("/fazendas/{fazenda_id}")
def editar_fazenda(fazenda_id: str, nome: str = Form(...), usuario_id: str = Depends(get_usuario_atual)):
    if not nome.strip():
        raise HTTPException(400, "O nome não pode ficar vazio.")
    with get_cursor() as cur:
        if not _dono_fazenda(cur, fazenda_id, usuario_id):
            raise HTTPException(404, "Propriedade não encontrada.")
        cur.execute("UPDATE fazendas SET nome = %s WHERE id = %s RETURNING id, nome;", (nome.strip(), fazenda_id))
        return cur.fetchone()


@app.delete("/fazendas/{fazenda_id}")
def excluir_fazenda(fazenda_id: str, usuario_id: str = Depends(get_usuario_atual)):
    """Exclui a propriedade (tabela fazendas) e tudo embaixo dela (talhões, safras, amostras...)."""
    with get_cursor() as cur:
        if not _dono_fazenda(cur, fazenda_id, usuario_id):
            raise HTTPException(404, "Propriedade não encontrada.")
        cur.execute("""SELECT f.nome, (SELECT count(*) FROM talhoes t WHERE t.fazenda_id = f.id) AS n_talhoes
                       FROM fazendas f WHERE f.id = %s;""", (fazenda_id,))
        info = cur.fetchone()
        cur.execute("DELETE FROM fazendas WHERE id = %s;", (fazenda_id,))
        return {"excluido": True, **info}


@app.patch("/talhoes/{talhao_id}")
def editar_talhao(talhao_id: str, nome: str | None = Form(None), sistema_plantio: str | None = Form(None),
                  usuario_id: str = Depends(get_usuario_atual)):
    campos = {k: v.strip() for k, v in {"nome": nome, "sistema_plantio": sistema_plantio}.items() if v is not None}
    if "nome" in campos and not campos["nome"]:
        raise HTTPException(400, "O nome não pode ficar vazio.")
    with get_cursor() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        if campos:
            sets = ", ".join(f"{k} = %s" for k in campos)
            cur.execute(f"UPDATE talhoes SET {sets} WHERE id = %s;", (*campos.values(), talhao_id))
        cur.execute("SELECT id, nome, sistema_plantio, area_ha FROM talhoes WHERE id = %s;", (talhao_id,))
        return cur.fetchone()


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
            WHERE p.usuario_id = %s""" + _escopo_sql(usuario_id)[0] + """
            ORDER BY p.nome, f.nome, t.nome;
        """, (usuario_id, *_escopo_sql(usuario_id)[1]))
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
def criar_safra(talhao_id: str, nome: str = Form(""), cultura: str = Form(""),
                 cultivar: str = Form(""), produtividade_esperada: float | None = Form(None),
                 cad_safra_id: str | None = Form(None), cultura_id: str | None = Form(None),
                 cultivar_id: str | None = Form(None), usuario_id: str = Depends(get_usuario_atual)):
    """
    Vincula uma safra ao talhão. O caminho normal é escolher nos cadastros básicos
    (cad_safra_id, cultura_id, cultivar_id); os nomes são copiados do cadastro.
    Ainda aceita nome/cultura em texto, para compatibilidade.
    """
    with get_cursor() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        data_inicio = None
        if cad_safra_id or cultura_id or cultivar_id:
            try:
                if cad_safra_id:
                    cur.execute("SELECT nome, data_inicio FROM cad_safras WHERE id = %s AND usuario_id = %s;", (cad_safra_id, usuario_id))
                    r = cur.fetchone()
                    if not r:
                        raise HTTPException(400, "Safra não encontrada nos cadastros básicos.")
                    nome, data_inicio = r["nome"], r["data_inicio"]
                    cur.execute("SELECT 1 FROM safras WHERE talhao_id = %s AND cad_safra_id = %s;", (talhao_id, cad_safra_id))
                    if cur.fetchone():
                        raise HTTPException(409, f"O talhão já tem a safra {nome}.")
                if cultura_id:
                    cur.execute("SELECT nome FROM cad_culturas WHERE id = %s AND usuario_id = %s;", (cultura_id, usuario_id))
                    r = cur.fetchone()
                    if not r:
                        raise HTTPException(400, "Cultura não encontrada nos cadastros básicos.")
                    cultura = r["nome"]
                if cultivar_id:
                    cur.execute("""SELECT cv.nome FROM cad_cultivares cv JOIN cad_culturas c ON c.id = cv.cultura_id
                                   WHERE cv.id = %s AND c.usuario_id = %s AND (%s::uuid IS NULL OR c.id = %s::uuid);""",
                                (cultivar_id, usuario_id, cultura_id, cultura_id))
                    r = cur.fetchone()
                    if not r:
                        raise HTTPException(400, "Cultivar não encontrada para essa cultura.")
                    cultivar = r["nome"]
            except psycopg2.errors.UndefinedTable:
                raise HTTPException(409, CADASTROS_DICA_SQL)
        if not (nome or "").strip():
            raise HTTPException(400, "Escolha a safra.")
        if cad_safra_id or cultura_id or cultivar_id:
            cur.execute("""INSERT INTO safras (talhao_id, nome, cultura, cultivar, produtividade_esperada, data_inicio,
                                               cad_safra_id, cultura_id, cultivar_id)
                           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id, nome, cultura, cultivar;""",
                        (talhao_id, nome.strip(), cultura, cultivar, produtividade_esperada, data_inicio,
                         cad_safra_id, cultura_id, cultivar_id))
        else:
            cur.execute("""INSERT INTO safras (talhao_id, nome, cultura, cultivar, produtividade_esperada)
                           VALUES (%s,%s,%s,%s,%s) RETURNING id, nome, cultura;""",
                        (talhao_id, nome.strip(), cultura, cultivar, produtividade_esperada))
        return cur.fetchone()


@app.get("/talhoes/{talhao_id}/safras")
def listar_safras(talhao_id: str, usuario_id: str = Depends(get_usuario_atual)):
    with get_cursor() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        cur.execute("""
            SELECT s.id, s.nome, s.cultura, s.cultivar, s.produtividade_esperada, s.cad_safra_id,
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
            WHERE p.usuario_id = %s""" + _escopo_sql(usuario_id)[0] + """
            ORDER BY t.criado_em LIMIT 1;
        """, (usuario_id, *_escopo_sql(usuario_id)[1]))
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


# Classificação — as faixas são lidas como aparecem na tela (ex.: Muito Baixo < 0,2 · Baixo 0,2–0,5 · Médio 0,6–1,0 ·
# Alto 1,1–2,0 · Muito Alto > 2,0):
#   · primeira classe: v < limite superior;  última: v > limite superior da anterior;
#   · classes do meio: de "inf" a "sup" com o sup incluído; o intervalo até a próxima faixa (0,5 → 0,6) fica com a de baixo.
#   Ex.: 0,5 → Baixo · 0,55 → Baixo · 0,6 → Médio · 1,0 → Médio · 2,0 → Alto · 2,01 → Muito Alto.
#   Faixas encostadas (P: Baixo 6–12 · Médio 12–20): 12 → Baixo, como "6,1 a 12,0" nos manuais.
# Limites e valores são arredondados a 6 casas para o 0,6 gravado como real não ficar acima de 0,6.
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
                LEFT JOIN (SELECT origem, atributo, classe, ub, ub_incl,
                       LAG(ub) OVER w AS lb, NOT COALESCE(LAG(ub_incl) OVER w, FALSE) AS lb_incl
                FROM (SELECT origem, atributo, classe, inf,
                             CASE WHEN nx IS NULL THEN NULL WHEN pv IS NULL THEN sup ELSE GREATEST(COALESCE(sup, nx), nx) END AS ub,
                             (pv IS NOT NULL AND nx IS NOT NULL AND sup >= nx) AS ub_incl
                      FROM (SELECT origem, atributo, classe, round(limite_inf::numeric, 6) AS inf, round(limite_sup::numeric, 6) AS sup,
                                   round((LEAD(limite_inf) OVER (PARTITION BY origem, atributo ORDER BY limite_inf NULLS FIRST))::numeric, 6) AS nx,
                                   LAG(classe) OVER (PARTITION BY origem, atributo ORDER BY limite_inf NULLS FIRST) AS pv
                            FROM regras_classificacao) f) g
                WINDOW w AS (PARTITION BY origem, atributo ORDER BY inf NULLS FIRST)) rc
                    ON rc.origem = 'Datafarm' AND rc.atributo = ma.atributo_classificacao
                    AND (rc.lb IS NULL OR round((al.valor * COALESCE(ma.fator,1.0))::numeric, 6) > rc.lb
                         OR (rc.lb_incl AND round((al.valor * COALESCE(ma.fator,1.0))::numeric, 6) = rc.lb))
                    AND (rc.ub IS NULL OR round((al.valor * COALESCE(ma.fator,1.0))::numeric, 6) < rc.ub
                         OR (rc.ub_incl AND round((al.valor * COALESCE(ma.fator,1.0))::numeric, 6) = rc.ub))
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
            LEFT JOIN (SELECT origem, atributo, classe, ub, ub_incl,
                       LAG(ub) OVER w AS lb, NOT COALESCE(LAG(ub_incl) OVER w, FALSE) AS lb_incl
                FROM (SELECT origem, atributo, classe, inf,
                             CASE WHEN nx IS NULL THEN NULL WHEN pv IS NULL THEN sup ELSE GREATEST(COALESCE(sup, nx), nx) END AS ub,
                             (pv IS NOT NULL AND nx IS NOT NULL AND sup >= nx) AS ub_incl
                      FROM (SELECT origem, atributo, classe, round(limite_inf::numeric, 6) AS inf, round(limite_sup::numeric, 6) AS sup,
                                   round((LEAD(limite_inf) OVER (PARTITION BY origem, atributo ORDER BY limite_inf NULLS FIRST))::numeric, 6) AS nx,
                                   LAG(classe) OVER (PARTITION BY origem, atributo ORDER BY limite_inf NULLS FIRST) AS pv
                            FROM regras_classificacao) f) g
                WINDOW w AS (PARTITION BY origem, atributo ORDER BY inf NULLS FIRST)) rc
                ON rc.origem = 'Datafarm' AND rc.atributo = ma.atributo_classificacao
                AND (rc.lb IS NULL OR round((al.valor * COALESCE(ma.fator,1.0))::numeric, 6) > rc.lb
                         OR (rc.lb_incl AND round((al.valor * COALESCE(ma.fator,1.0))::numeric, 6) = rc.lb))
                AND (rc.ub IS NULL OR round((al.valor * COALESCE(ma.fator,1.0))::numeric, 6) < rc.ub
                         OR (rc.ub_incl AND round((al.valor * COALESCE(ma.fator,1.0))::numeric, 6) = rc.ub))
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
        # faixas de classificação de cada atributo, já na unidade do laudo (usadas no Diagnóstico: alvo = início da classe "Alto")
        cur.execute("""
            SELECT ma.atributo_laudo AS atributo, rc.classe,
                   rc.limite_inf / NULLIF(COALESCE(ma.fator, 1.0), 0) AS inf,
                   rc.limite_sup / NULLIF(COALESCE(ma.fator, 1.0), 0) AS sup
            FROM mapa_atributos ma
            JOIN regras_classificacao rc ON rc.origem = 'Datafarm' AND rc.atributo = ma.atributo_classificacao
            WHERE ma.atributo_laudo = ANY(%s)
            ORDER BY ma.atributo_laudo, rc.limite_inf NULLS FIRST;
        """, ([r["atributo"] for r in elements_meta_rows],))
        limites = {}
        for r in cur.fetchall():
            limites.setdefault(r["atributo"], []).append({"classe": r["classe"],
                "inf": float(r["inf"]) if r["inf"] is not None else None, "sup": float(r["sup"]) if r["sup"] is not None else None})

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
        "limites": limites,
        "geo": {
            "viewBox": [0, 0, round(W, 1), round(H, 1)],
            "bbox": [minx, miny, maxx, maxy],          # lon/lat do viewBox (fundo de satélite)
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


# ============================================================
# Leitor de GeoTIFF/COG em Python puro (sem GDAL/rasterio)
# O rasterio instalado pelo pip depende da libexpat do sistema, que não existe na instância do Render
# ("ImportError: libexpat.so.1"). Este leitor lê só os blocos (tiles) necessários por requisições HTTP
# com Range — ou do arquivo local — e cobre o que usamos: Sentinel-2 L2A (Earth Search), Copernicus DEM
# e MDTs enviados pelo usuário. Compressão: nenhuma, Deflate, LZW, PackBits (ZSTD/JPEG não).
# Preditores 2 (inteiro) e 3 (ponto flutuante). Tiles ou faixas (strips); 1ª banda.
# ============================================================
import struct as _struct, zlib as _zlib

_TIFF_TIPOS = {1: ("B", 1), 2: ("s", 1), 3: ("H", 2), 4: ("I", 4), 5: ("II", 8), 6: ("b", 1), 7: ("B", 1), 8: ("h", 2),
               9: ("i", 4), 10: ("ii", 8), 11: ("f", 4), 12: ("d", 8), 16: ("Q", 8), 17: ("q", 8), 18: ("Q", 8)}


def _lzw_tiff(dados, tam_saida):
    """Decodificador LZW do TIFF (MSB primeiro, 'early change')."""
    out = bytearray()
    tabela = [bytes([i]) for i in range(256)] + [b"", b""]
    nbits, buf, nb, pos, ant = 9, 0, 0, 0, None
    n = len(dados)
    while len(out) < tam_saida:
        while nb < nbits:
            if pos >= n:
                return bytes(out)
            buf = (buf << 8) | dados[pos]; pos += 1; nb += 8
        cod = (buf >> (nb - nbits)) & ((1 << nbits) - 1); nb -= nbits
        if cod == 257:
            break
        if cod == 256:
            tabela = tabela[:258]; nbits = 9; ant = None
            continue
        if ant is None:
            ent = tabela[cod]; out += ent; ant = ent
            continue
        if cod < len(tabela):
            ent = tabela[cod]; tabela.append(ant + ent[:1])
        else:
            ent = ant + ant[:1]; tabela.append(ent)
        out += ent; ant = ent
        if len(tabela) + 1 >= (1 << nbits) and nbits < 12:
            nbits += 1
    return bytes(out)


def _packbits(dados):
    out, i, n = bytearray(), 0, len(dados)
    while i < n:
        c = dados[i]; i += 1
        if c < 128:
            out += dados[i:i + c + 1]; i += c + 1
        elif c > 128:
            out += bytes([dados[i]]) * (257 - c); i += 1
    return bytes(out)


class CogLeitor:
    """GeoTIFF (local ou por URL). Atributos: largura, altura, epsg, geo (x0, rx, y0, ry: canto superior esquerdo
    e tamanho do pixel, ry negativo), nodata. Método ler(c0, r0, w, h) -> numpy float32 com NaN fora/sem dado."""

    def __init__(self, origem, timeout=40):
        self.origem, self.timeout = origem, timeout
        self._url = isinstance(origem, str) and origem.lower().startswith(("http://", "https://"))
        self._arq = None if self._url else open(origem, "rb")
        self._cab = self._bytes(0, 131072)
        if len(self._cab) < 16:
            raise ValueError("Arquivo TIFF vazio ou inacessível.")
        o = self._cab[:2]
        if o not in (b"II", b"MM"):
            raise ValueError("O arquivo não é um GeoTIFF.")
        self.e = "<" if o == b"II" else ">"
        mag = _struct.unpack(self.e + "H", self._cab[2:4])[0]
        self.big = mag == 43
        if mag not in (42, 43):
            raise ValueError("O arquivo não é um GeoTIFF.")
        ifd = _struct.unpack(self.e + ("Q" if self.big else "I"), self._cab[8:16] if self.big else self._cab[4:8])[0]
        t = self._ifd(ifd)
        g = lambda k, d=None: t.get(k, d)
        self.largura, self.altura = int(g(256)[0]), int(g(257)[0])
        bits, fmt = int(g(258, [8])[0]), int(g(339, [1])[0])
        self.spp = int(g(277, [1])[0])
        self.planar = int(g(284, [1])[0])
        self.comp, self.pred = int(g(259, [1])[0]), int(g(317, [1])[0])
        if self.comp not in (1, 5, 8, 32773, 32946):
            nomes = {7: "JPEG", 34887: "LERC", 50000: "ZSTD", 34925: "LZMA", 50001: "WEBP"}
            raise ValueError(f"Compressão {nomes.get(self.comp, self.comp)} não suportada. Salve o GeoTIFF com compressão Deflate/LZW ou sem compressão.")
        cod = {(1, 8): "u1", (1, 16): "u2", (1, 32): "u4", (2, 8): "i1", (2, 16): "i2", (2, 32): "i4", (3, 32): "f4", (3, 64): "f8"}.get((fmt, bits))
        if not cod:
            raise ValueError(f"Tipo de dado não suportado ({bits} bits, formato {fmt}).")
        import numpy as np
        self.np = np
        self.dtype = np.dtype(self.e + cod)
        if 322 in t:
            self.bw, self.bh = int(g(322)[0]), int(g(323)[0]); self.offs, self.cnts = g(324), g(325)
        else:
            self.bw, self.bh = self.largura, int(g(278, [self.altura])[0]); self.offs, self.cnts = g(273), g(279)
        self.bh = min(self.bh, self.altura) if 322 not in t else self.bh
        self.nx = -(-self.largura // self.bw)
        self.ny = -(-self.altura // self.bh)
        nd = g(42113)
        try:
            self.nodata = float(nd.strip().strip("\x00")) if nd else None
        except Exception:
            self.nodata = None
        # georreferência
        if 34264 in t:
            m = t[34264]; x0, rx, y0, ry = m[3], m[0], m[7], m[5]
        elif 33550 in t and 33922 in t:
            sx, sy = t[33550][0], t[33550][1]; tp = t[33922]
            x0, y0, rx, ry = tp[3] - tp[0] * sx, tp[4] + tp[1] * sy, sx, -sy
        else:
            raise ValueError("O arquivo não tem sistema de coordenadas (sem georreferência). Exporte o MDT já georreferenciado.")
        chaves = {}
        gk = t.get(34735)
        if gk:
            for k in range(4, 4 + 4 * int(gk[3]), 4):
                chave, loc, cont, val = gk[k:k + 4]
                if loc == 0:
                    chaves[chave] = val
        if chaves.get(1025) == 2:                     # PixelIsPoint: o GDAL desloca meio pixel
            x0, y0 = x0 - rx / 2, y0 - ry / 2
        self.geo = (float(x0), float(rx), float(y0), float(ry))
        epsg = chaves.get(3072) or chaves.get(2048)
        if not epsg or epsg == 32767:
            if chaves.get(1024) == 2 or (abs(rx) < 0.1 and -181 <= x0 <= 181):
                epsg = 4326
            else:
                raise ValueError("O sistema de coordenadas do arquivo não é um código EPSG padrão. Exporte em SIRGAS 2000 / UTM ou WGS 84.")
        self.epsg = int(epsg)

    def fechar(self):
        if self._arq:
            self._arq.close(); self._arq = None
    close = fechar

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.fechar()

    # ---- E/S ----
    def _bytes(self, ini, n):
        if not self._url:
            self._arq.seek(ini); return self._arq.read(n)
        import urllib.request, urllib.error, time
        try:
            import ssl, certifi
            ctx = ssl.create_default_context(cafile=certifi.where())
        except Exception:
            ctx = None
        req = urllib.request.Request(self.origem, headers={"Range": f"bytes={ini}-{ini + n - 1}", "User-Agent": "terranexo/1.0"})
        for tent in range(4):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout, context=ctx) as r:
                    d = r.read()
                    if r.status == 200 and len(d) > n:          # servidor ignorou o Range
                        d = d[ini:ini + n]
                    return d
            except urllib.error.HTTPError as e:
                if e.code == 416:
                    return b""
                if e.code < 500 or tent == 3:
                    raise
            except (urllib.error.URLError, TimeoutError, OSError):
                if tent == 3:
                    raise
            time.sleep(1.5 * (tent + 1))

    def _pedaco(self, ini, n):
        if ini + n <= len(self._cab):
            return self._cab[ini:ini + n]
        return self._bytes(ini, n)

    def _ifd(self, off):
        e = self.e
        if self.big:
            n = _struct.unpack(e + "Q", self._pedaco(off, 8))[0]; tam, ini, vt = 20, off + 8, 8
        else:
            n = _struct.unpack(e + "H", self._pedaco(off, 2))[0]; tam, ini, vt = 12, off + 2, 4
        bloco = self._pedaco(ini, n * tam)
        tags = {}
        for k in range(n):
            ent = bloco[k * tam:(k + 1) * tam]
            tag, tipo = _struct.unpack(e + "HH", ent[:4])
            cont = _struct.unpack(e + ("Q" if self.big else "I"), ent[4:4 + (8 if self.big else 4)])[0]
            if tipo not in _TIFF_TIPOS:
                continue
            f, sz = _TIFF_TIPOS[tipo]
            total = sz * cont
            vbytes = ent[tam - vt:]
            if total > vt:
                p = _struct.unpack(e + ("Q" if self.big else "I"), vbytes)[0]
                vbytes = self._pedaco(p, total)
            else:
                vbytes = vbytes[:total]
            if tipo == 2:
                tags[tag] = vbytes.decode("latin-1", "ignore")
            elif tipo in (5, 10):
                v = _struct.unpack(e + f[0] * (2 * cont), vbytes); tags[tag] = [v[i] / (v[i + 1] or 1) for i in range(0, len(v), 2)]
            else:
                tags[tag] = list(_struct.unpack(e + f * cont, vbytes)) if cont < 4_000_000 else None
        return tags

    # ---- decodificação de um bloco ----
    def _bloco(self, raw):
        np = self.np
        bw, bh, spp = self.bw, self.bh, (self.spp if self.planar == 1 else 1)
        esperado = bw * bh * spp * self.dtype.itemsize
        if self.comp in (8, 32946):
            raw = _zlib.decompress(raw)
        elif self.comp == 5:
            raw = _lzw_tiff(raw, esperado)
        elif self.comp == 32773:
            raw = _packbits(raw)
        if len(raw) < esperado:                       # última faixa (strip) mais curta
            raw = raw + b"\x00" * (esperado - len(raw))
        raw = raw[:esperado]
        if self.pred == 3:
            nb = self.dtype.itemsize
            b = np.frombuffer(raw, np.uint8).reshape(bh, bw * spp * nb)
            b = np.cumsum(b, axis=1, dtype=np.uint8).reshape(bh, nb, bw * spp).transpose(0, 2, 1)
            a = np.ascontiguousarray(b).view(np.dtype(">" + self.dtype.str[1:])).reshape(bh, bw, spp)
        else:
            a = np.frombuffer(raw, self.dtype).reshape(bh, bw, spp)
            if self.pred == 2:
                a = np.cumsum(a, axis=1, dtype=self.dtype)
        return a[:, :, 0]

    def ler(self, c0, r0, w, h):
        """Janela (coluna, linha, largura, altura) da 1ª banda, em float32; fora do raster e nodata = NaN."""
        np = self.np
        out = np.full((h, w), np.nan, np.float32)
        ca, cb = max(c0, 0), min(c0 + w, self.largura)
        ra, rb = max(r0, 0), min(r0 + h, self.altura)
        if ca >= cb or ra >= rb:
            return out
        tx0, tx1 = ca // self.bw, (cb - 1) // self.bw
        ty0, ty1 = ra // self.bh, (rb - 1) // self.bh
        lista = []
        for ty in range(ty0, ty1 + 1):
            for tx in range(tx0, tx1 + 1):
                i = ty * self.nx + tx
                lista.append((self.offs[i], self.cnts[i], tx, ty))
        lista.sort()
        # junta blocos vizinhos no arquivo numa só requisição (menos idas e vindas pela rede)
        grupos, atual = [], []
        for it in lista:
            if it[1] == 0:
                grupos.append([it]); continue
            if atual and it[0] - (atual[-1][0] + atual[-1][1]) <= 65536 and it[0] + it[1] - atual[0][0] <= 16_000_000:
                atual.append(it)
            else:
                if atual: grupos.append(atual)
                atual = [it]
        if atual: grupos.append(atual)
        for gr in grupos:
            ini = gr[0][0]
            if gr[0][1] == 0:
                dados = None
            else:
                dados = self._bytes(ini, gr[-1][0] + gr[-1][1] - ini)
            for off, cnt, tx, ty in gr:
                if cnt == 0:
                    bloco = np.zeros((self.bh, self.bw), self.dtype)
                else:
                    bloco = self._bloco(dados[off - ini:off - ini + cnt])
                bx, by = tx * self.bw, ty * self.bh
                xa, xb = max(bx, ca), min(bx + self.bw, cb)
                ya, yb = max(by, ra), min(by + self.bh, rb)
                out[ya - r0:yb - r0, xa - c0:xb - c0] = bloco[ya - by:yb - by, xa - bx:xb - bx]
        if self.nodata is not None:
            out[out == np.float32(self.nodata)] = np.nan
        return out

    def amostrar(self, xs, ys, metodo="bilinear"):
        """Valores nas coordenadas xs/ys (no CRS do arquivo); lê só a janela que cobre os pontos."""
        np = self.np
        x0, rx, y0, ry = self.geo
        cols, rows = (np.asarray(xs, float) - x0) / rx - 0.5, (np.asarray(ys, float) - y0) / ry - 0.5
        ok = np.isfinite(cols) & np.isfinite(rows)
        res = np.full(cols.shape, np.nan, np.float32)
        if not ok.any():
            return res
        c0, c1 = int(np.floor(cols[ok].min())) - 1, int(np.ceil(cols[ok].max())) + 2
        r0, r1 = int(np.floor(rows[ok].min())) - 1, int(np.ceil(rows[ok].max())) + 2
        if (c1 - c0) * (r1 - r0) > 60_000_000:
            raise ValueError("Área grande demais para ler de uma vez.")
        jan = self.ler(c0, r0, c1 - c0, r1 - r0)
        cc, rr = cols - c0, rows - r0
        if metodo == "nearest":
            ci, ri = np.round(cc).astype(int), np.round(rr).astype(int)
            v = (ci >= 0) & (ri >= 0) & (ci < jan.shape[1]) & (ri < jan.shape[0]) & ok
            res[v] = jan[ri[v], ci[v]]
            return res
        ci, ri = np.floor(cc).astype(int), np.floor(rr).astype(int)
        fx, fy = cc - ci, rr - ri
        v = (ci >= 0) & (ri >= 0) & (ci + 1 < jan.shape[1]) & (ri + 1 < jan.shape[0]) & ok
        ci, ri, fx, fy = ci[v], ri[v], fx[v], fy[v]
        a, b, c, d = jan[ri, ci], jan[ri, ci + 1], jan[ri + 1, ci], jan[ri + 1, ci + 1]
        res[v] = a * (1 - fx) * (1 - fy) + b * fx * (1 - fy) + c * (1 - fx) * fy + d * fx * fy
        return res


def _crs_info(epsg):
    from pyproj import CRS
    c = CRS.from_epsg(epsg)
    try:
        fator = c.axis_info[0].unit_conversion_factor or 1.0
    except Exception:
        fator = 1.0
    return c, c.is_geographic, fator


def _resolucao_nativa_m(ds, lat_ref):
    rx, ry = abs(ds.geo[1]), abs(ds.geo[3])
    _, geog, fator = _crs_info(ds.epsg)
    if geog:
        return min(rx * 111320.0 * math.cos(math.radians(lat_ref)), ry * 111320.0)
    return min(rx, ry) * fator


def _abrir_raster(origem):
    return CogLeitor(origem)


def _amostrar_raster(ds, lats, lons, esp_m):
    """Altitude (NaN se não houver) do raster nos pontos lat/lon. Lê só a janela que cobre os pontos e,
    se o raster for bem mais fino que a grade (drone, por exemplo), reduz por média em blocos —
    o resultado é uma média local, não um pixel isolado."""
    from pyproj import Transformer
    lats, lons = np.asarray(lats, float), np.asarray(lons, float)
    if ds.epsg == 4326:
        xs, ys = lons, lats
    else:
        xs, ys = Transformer.from_crs(4326, ds.epsg, always_xy=True).transform(lons, lats)
    x0, rx, y0, ry = ds.geo
    cols, rows = (np.asarray(xs) - x0) / rx, (np.asarray(ys) - y0) / ry
    cmin, cmax = int(math.floor(np.nanmin(cols))) - 2, int(math.ceil(np.nanmax(cols))) + 2
    rmin, rmax = int(math.floor(np.nanmin(rows))) - 2, int(math.ceil(np.nanmax(rows))) + 2
    cmin, rmin = max(cmin, 0), max(rmin, 0)
    cmax, rmax = min(cmax, ds.largura), min(rmax, ds.altura)
    if cmax <= cmin or rmax <= rmin:
        return np.full(lats.shape, np.nan)
    w, h = cmax - cmin, rmax - rmin
    f = max(1, int((esp_m / 2.0) / max(_resolucao_nativa_m(ds, float(lats.mean())), 1e-6)))
    if w * h > 400_000_000:
        raise ValueError("O MDT é fino demais para a área do talhão. Reduza a resolução para 1–2 m antes de importar.")
    if f == 1:
        arr = ds.ler(cmin, rmin, w, h)
    else:                                   # média por blocos f×f, lida em faixas para limitar a memória
        out_w, out_h = math.ceil(w / f), math.ceil(h / f)
        arr = np.full((out_h, out_w), np.nan, np.float32)
        passo = max(1, 4_000_000 // max(1, w * f))
        for j0 in range(0, out_h, passo):
            j1 = min(out_h, j0 + passo)
            bl = ds.ler(cmin, rmin + j0 * f, out_w * f, (j1 - j0) * f)
            bl = bl.reshape(j1 - j0, f, out_w, f)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", category=RuntimeWarning)
                arr[j0:j1] = np.nanmean(bl, axis=(1, 3))
        w, h = out_w * f, out_h * f
    arr = arr.astype("float32")
    arr[(arr < -1000) | (arr > 9000)] = np.nan       # nodata típico sem declaração (-9999, -32768, 3.4e38)
    out_h, out_w = arr.shape
    sx, sy = w / out_w, h / out_h
    return _bilinear(arr, (cols - cmin) / sx - 0.5, (rows - rmin) / sy - 0.5)


# ---------- Fonte 1: Copernicus GLO-30 ----------
def _nome_tile_copernicus(lat_i, lon_i):
    return (f"Copernicus_DSM_COG_10_{'N' if lat_i >= 0 else 'S'}{abs(lat_i):02d}_00_"
            f"{'E' if lon_i >= 0 else 'W'}{abs(lon_i):03d}_00_DEM")


def _elev_copernicus(lats, lons, esp_m):
    lats, lons = np.asarray(lats, float), np.asarray(lons, float)
    out = np.full(lats.shape, np.nan)
    li, lj = np.floor(lats).astype(int), np.floor(lons).astype(int)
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
_RE_GMS = re.compile(r"^\s*([-+]?\d+(?:[.,]\d+)?)\s*[°º:\s]\s*(?:(\d+(?:[.,]\d+)?)\s*['′:\s]\s*(?:(\d+(?:[.,]\d+)?)\s*(?:\"|″|''|)?)?)?\s*([NSEWLO])?\s*$", re.I)


def _coord_num(v):
    """Número de coordenada/altitude escrito de qualquer jeito: -29.299393°, -29,299393, 29°17'57.8"S,
    53 17 18 W, 319 m, 1.234,56. Devolve float ou NaN."""
    t = str(v).strip().replace("\u00a0", " ")
    if not t or t.lower() in ("nan", "none", "-"):
        return float("nan")
    hemi = None
    m = re.match(r"^([NSEWLO])\s*(.+)$", t, re.I)       # hemisfério na frente: S 29°17'...
    if m:
        hemi, t = m.group(1).upper(), m.group(2)
    t = re.sub(r"\s*(m|metros?)$", "", t, flags=re.I)  # unidade da altitude
    g = _RE_GMS.match(t)
    if g and (g.group(2) or g.group(4) or "°" in t or "º" in t):
        f = lambda x: float(x.replace(",", ".")) if x else 0.0
        graus = f(g.group(1))
        val = abs(graus) + f(g.group(2)) / 60 + f(g.group(3)) / 3600
        h = (g.group(4) or hemi or "").upper()
        neg = graus < 0 or str(g.group(1)).startswith("-") or h in ("S", "W", "O")
        return -val if neg else val
    t = t.replace(" ", "")
    if t.count(",") == 1 and t.count(".") >= 1 and t.rfind(",") > t.rfind("."):   # 1.234,56
        t = t.replace(".", "").replace(",", ".")
    else:
        t = t.replace(",", ".")
    try:
        val = float(t)
    except ValueError:
        return float("nan")
    if hemi in ("S", "W", "O"):
        val = -abs(val)
    return val


def _ler_pontos_xyz(caminho, poly, epsg):
    """Lê CSV/TXT/XYZ com colunas X,Y,Z. Devolve (lons, lats, zs, descrição do sistema de coordenadas)."""
    from pyproj import Transformer
    def _ler(header):
        for enc in ("utf-8-sig", "latin-1"):
            try:
                return pd.read_csv(caminho, sep=None, engine="python", header=header, dtype=str, encoding=enc)
            except UnicodeDecodeError:
                continue
        raise HTTPException(422, "Não consegui ler o arquivo de texto (codificação desconhecida).")
    df = _ler(0)
    def _num(s):
        return s.astype(str).map(_coord_num).astype(float)
    nomes = [re.sub(r"\s*\(.*\)$", "", str(c).strip().lower()) for c in df.columns]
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
        raise HTTPException(422, f"Só consegui ler {len(x)} pontos válidos (X, Y, Z numéricos). Confira se as colunas são "
                                 "longitude/X, latitude/Y e altitude/Z e se os números usam ponto ou vírgula decimal.")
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
    # distância típica entre pontos vizinhos: define se o levantamento é denso (RTK, drone) ou esparso (a pé, GPS)
    dnn, _ = cKDTree(np.column_stack([px, py])).query(np.column_stack([px, py]), k=2)
    sp = float(np.median(dnn[:, 1])) if len(px) > 1 else 10.0
    esparso = sp > 10.0 and len(px) <= 20000
    if esp_usuario:
        esp = esp_usuario
    elif esparso:
        esp = min(10.0, max(2.0, sp / 6))        # grade fina; a superfície vem de uma interpolação suave
    else:
        esp = max(2.0, math.sqrt(area / len(px)))
    esp = _escolher_espacamento(poly, esp, DEM_MAX_PONTOS)
    # arquivos enormes: mantém 1 ponto por célula de esp/2 (evita triangulação pesada sem perder forma)
    if len(px) > 300000:
        _, keep = np.unique(np.stack([np.round(px / (esp / 2)), np.round(py / (esp / 2))], axis=1), axis=0, return_index=True)
        px, py, z = px[keep], py[keep], z[keep]
    grade, pts = _montar_grade(poly, esp)
    gx, gy = pts["lon"] * m_lon, pts["lat"] * m_lat
    dist, _ = cKDTree(np.column_stack([px, py])).query(np.column_stack([gx, gy]))
    aviso = AVISO_MDT
    if esparso:
        # poucos pontos e espaçados (ex.: 1 ponto a cada 70 m): spline de placa fina, superfície suave entre os pontos
        from scipy.interpolate import RBFInterpolator
        cx0, cy0 = px.mean(), py.mean()
        rbf = RBFInterpolator(np.column_stack([px - cx0, py - cy0]), z, kernel="thin_plate_spline", smoothing=0.0, degree=1)
        elev = np.asarray(rbf(np.column_stack([gx - cx0, gy - cy0])), float)
        elev[dist > max(1.5 * sp, 40.0)] = np.nan          # não extrapola longe dos pontos
        aviso = (f"MDT importado de {len(px)} pontos espaçados ~{sp:.0f} m: o relevo entre os pontos é interpolado "
                 "(spline de placa fina) e não mostra formas menores que esse espaçamento. Serve para visão geral, "
                 "declividade e zonas de manejo; para locar terraços, prefira levantamento mais denso (RTK, drone ou "
                 "telemetria de máquina).")
    else:
        interp = LinearNDInterpolator(np.column_stack([px, py]), z)
        elev = np.asarray(interp(gx, gy), float)
        # não inventa relevo onde não há medição: descarta células longe de qualquer ponto
        elev[dist > max(4 * esp, 30.0)] = np.nan
    return _fechar_relevo(grade, pts, elev, esp, f"MDT importado — pontos ({len(px)} usados)", "mdt_pontos", aviso,
                          extra={"sistema_entrada": origem, "n_pontos": int(len(px)), "espacamento_pontos_m": round(sp, 1)})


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
                crs = f"EPSG:{ds.epsg}"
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
        "lon0": rel["lon0"], "lat0": rel["lat0"], "dlon": rel["dlon"], "dlat": rel["dlat"],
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
    return {"propriedade": prop, "viewBox": [0, 0, round(W, 1), round(H, 1)], "bbox": [minx, miny, maxx, maxy],
            "area_total_ha": round(sum(t["area_ha"] for t in talhoes), 2), "talhoes": talhoes}


# ============================================================
# Terraceamento — MDT do talhão, projetos e linhas de terraço
# ============================================================
# O cálculo das linhas (curvas de nível, traçado em gradiente, espaçamento IAC)
# roda no app; aqui o backend guarda o MDT recortado pelo talhão, os projetos
# e as linhas finais com geometria 3D no PostGIS.
# Tabelas: rodar migracoes/002_terraceamento.sql no SQL Editor do Supabase.
import gzip
import numpy as np
from typing import Literal
from fastapi.responses import Response as _Resp

TERRACO_DICA_SQL = ("As tabelas de terraceamento ainda não existem no banco. Rode no SQL Editor do Supabase "
                    "o conteúdo do arquivo migracoes/002_terraceamento.sql.")
MDT_MAX_CELULAS = 6_000_000


@contextmanager
def _cursor_terraco():
    try:
        with get_cursor() as cur:
            yield cur
    except psycopg2.errors.UndefinedTable:
        raise HTTPException(409, TERRACO_DICA_SQL)


def _dono_mdt(cur, mdt_id: str, usuario_id: str):
    cur.execute("""SELECT m.talhao_id FROM mdts m JOIN talhoes t ON t.id = m.talhao_id
                   JOIN fazendas f ON f.id = t.fazenda_id JOIN propriedades p ON p.id = f.propriedade_id
                   WHERE m.id = %s AND p.usuario_id = %s;""", (mdt_id, usuario_id))
    r = cur.fetchone()
    return r["talhao_id"] if r else None


def _dono_projeto_terraco(cur, projeto_id: str, usuario_id: str):
    cur.execute("""SELECT pt.talhao_id FROM projetos_terraceamento pt JOIN talhoes t ON t.id = pt.talhao_id
                   JOIN fazendas f ON f.id = t.fazenda_id JOIN propriedades p ON p.id = f.propriedade_id
                   WHERE pt.id = %s AND p.usuario_id = %s;""", (projeto_id, usuario_id))
    r = cur.fetchone()
    return r["talhao_id"] if r else None


MDT_CAMPOS = "id, talhao_id, nome, origem, largura, altura, x0, y0, dx, dy, crs, resolucao_m, zmin, zmax, area_ha, criado_em"


@app.post("/talhoes/{talhao_id}/mdts")
async def criar_mdt(talhao_id: str, meta: str = Form(...), arquivo: UploadFile = File(...),
                    usuario_id: str = Depends(get_usuario_atual)):
    """
    Recebe o MDT já lido e recortado pelo talhão no app: `meta` (JSON com nome,
    origem, largura, altura, x0, y0, dx, dy, crs, resolucao_m, area_ha) e
    `arquivo` com a grade em Float32 little-endian (NaN = sem dado).
    """
    import json as _json
    try:
        m = _json.loads(meta)
        w, h = int(m["largura"]), int(m["altura"])
        x0, y0, dx, dy = (float(m[k]) for k in ("x0", "y0", "dx", "dy"))
        crs = m["crs"]
        assert isinstance(crs, dict) and crs.get("kind") in ("utm", "geo")
    except Exception:
        raise HTTPException(400, "Metadados do MDT inválidos.")
    if w < 3 or h < 3 or w * h > MDT_MAX_CELULAS:
        raise HTTPException(400, f"Grade do MDT fora do limite (3×3 a {MDT_MAX_CELULAS:,} células).")
    bruto = await arquivo.read()
    if len(bruto) != w * h * 4:
        raise HTTPException(400, "Tamanho dos dados não confere com largura × altura.")
    z = np.frombuffer(bruto, dtype="<f4")
    validos = z[np.isfinite(z)]
    if validos.size == 0:
        raise HTTPException(400, "O MDT não tem nenhuma célula com cota dentro do talhão.")
    with _cursor_terraco() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        cur.execute(f"""INSERT INTO mdts (talhao_id, nome, origem, largura, altura, x0, y0, dx, dy, crs,
                                         resolucao_m, zmin, zmax, area_ha, dados)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING {MDT_CAMPOS};""",
                    (talhao_id, str(m.get("nome") or "MDT")[:200], str(m.get("origem") or "geotiff")[:20], w, h,
                     x0, y0, dx, dy, Json(crs), m.get("resolucao_m"), float(validos.min()), float(validos.max()),
                     m.get("area_ha"), psycopg2.Binary(gzip.compress(bruto, 6))))
        return cur.fetchone()


@app.get("/talhoes/{talhao_id}/mdts")
def listar_mdts(talhao_id: str, usuario_id: str = Depends(get_usuario_atual)):
    with _cursor_terraco() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        cur.execute(f"SELECT {MDT_CAMPOS} FROM mdts WHERE talhao_id = %s ORDER BY criado_em DESC;", (talhao_id,))
        return cur.fetchall()


@app.get("/mdts/{mdt_id}/dados")
def baixar_mdt(mdt_id: str, usuario_id: str = Depends(get_usuario_atual)):
    """Grade do MDT em Float32 little-endian (largura × altura, linha 0 = norte)."""
    with _cursor_terraco() as cur:
        if not _dono_mdt(cur, mdt_id, usuario_id):
            raise HTTPException(404, "MDT não encontrado.")
        cur.execute("SELECT dados FROM mdts WHERE id = %s;", (mdt_id,))
        dados = bytes(cur.fetchone()["dados"])
    return _Resp(content=gzip.decompress(dados), media_type="application/octet-stream")


@app.delete("/mdts/{mdt_id}")
def excluir_mdt(mdt_id: str, usuario_id: str = Depends(get_usuario_atual)):
    with _cursor_terraco() as cur:
        if not _dono_mdt(cur, mdt_id, usuario_id):
            raise HTTPException(404, "MDT não encontrado.")
        cur.execute("SELECT count(*) AS n FROM projetos_terraceamento WHERE mdt_id = %s;", (mdt_id,))
        n = cur.fetchone()["n"]
        if n:
            raise HTTPException(409, f"Este MDT é usado por {n} projeto(s) de terraceamento. Exclua os projetos antes.")
        cur.execute("SELECT to_regclass('projetos_semeadura_nivel') IS NOT NULL AS ok;")
        if cur.fetchone()["ok"]:
            cur.execute("SELECT count(*) AS n FROM projetos_semeadura_nivel WHERE mdt_id = %s;", (mdt_id,))
            n = cur.fetchone()["n"]
            if n:
                raise HTTPException(409, f"Este MDT é usado por {n} projeto(s) de semeadura em nível. Exclua os projetos antes.")
        cur.execute("DELETE FROM mdts WHERE id = %s;", (mdt_id,))
    return {"excluido": True}


class LinhaTerracoBody(BaseModel):
    numero: int
    tipo: Literal["nivel", "gradiente"]
    cota: float
    gradiente_pct: float | None = None
    gradiente_medido: float | None = None
    sentido: str | None = None
    comprimento_m: float | None = None
    declividade_media: float | None = None
    alertas: list[str] = []
    coords: list[list[float]]          # [[lon, lat, cota], ...]


class ProjetoTerracoBody(BaseModel):
    nome: str | None = None
    tipo: Literal["nivel", "gradiente", "misto"] | None = None
    responsavel: str | None = None
    safra_id: str | None = None
    mdt_id: str | None = None
    parametros: dict | None = None
    estado: list | None = None
    status: str | None = None
    linhas: list[LinhaTerracoBody] | None = None


PROJ_CAMPOS = ("pt.id, pt.talhao_id, pt.safra_id, pt.mdt_id, pt.nome, pt.tipo, pt.responsavel, pt.parametros, "
               "pt.status, pt.criado_em, pt.atualizado_em, (SELECT s.nome FROM safras s WHERE s.id = pt.safra_id) AS safra_nome")


def _checar_mdt_safra(cur, talhao_id, mdt_id, safra_id):
    if mdt_id:
        cur.execute("SELECT 1 FROM mdts WHERE id = %s AND talhao_id = %s;", (mdt_id, talhao_id))
        if not cur.fetchone():
            raise HTTPException(400, "O MDT informado não pertence a este talhão.")
    if safra_id:
        cur.execute("SELECT 1 FROM safras WHERE id = %s AND talhao_id = %s;", (safra_id, talhao_id))
        if not cur.fetchone():
            raise HTTPException(400, "A safra informada não pertence a este talhão.")


@app.get("/talhoes/{talhao_id}/terraceamento")
def listar_projetos_terraco(talhao_id: str, usuario_id: str = Depends(get_usuario_atual)):
    with _cursor_terraco() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        cur.execute(f"""SELECT {PROJ_CAMPOS}, count(l.id) AS n_linhas, COALESCE(sum(l.comprimento_m),0) AS comprimento_total_m
                        FROM projetos_terraceamento pt LEFT JOIN linhas_terraco l ON l.projeto_id = pt.id
                        WHERE pt.talhao_id = %s GROUP BY pt.id ORDER BY pt.atualizado_em DESC;""", (talhao_id,))
        return cur.fetchall()


@app.post("/talhoes/{talhao_id}/terraceamento")
def criar_projeto_terraco(talhao_id: str, body: ProjetoTerracoBody, usuario_id: str = Depends(get_usuario_atual)):
    if not (body.nome or "").strip():
        raise HTTPException(400, "Dê um nome ao projeto.")
    with _cursor_terraco() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        _checar_mdt_safra(cur, talhao_id, body.mdt_id, body.safra_id)
        cur.execute("""INSERT INTO projetos_terraceamento (talhao_id, safra_id, mdt_id, nome, tipo, responsavel, parametros)
                       VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING id;""",
                    (talhao_id, body.safra_id, body.mdt_id, body.nome.strip()[:200], body.tipo or "nivel",
                     (body.responsavel or "")[:200], Json(body.parametros or {})))
        pid = cur.fetchone()["id"]
        cur.execute(f"SELECT {PROJ_CAMPOS}, pt.estado FROM projetos_terraceamento pt WHERE pt.id = %s;", (pid,))
        return cur.fetchone()


@app.get("/terraceamento/{projeto_id}")
def obter_projeto_terraco(projeto_id: str, usuario_id: str = Depends(get_usuario_atual)):
    with _cursor_terraco() as cur:
        if not _dono_projeto_terraco(cur, projeto_id, usuario_id):
            raise HTTPException(404, "Projeto não encontrado.")
        cur.execute(f"SELECT {PROJ_CAMPOS}, pt.estado FROM projetos_terraceamento pt WHERE pt.id = %s;", (projeto_id,))
        return cur.fetchone()


@app.put("/terraceamento/{projeto_id}")
def salvar_projeto_terraco(projeto_id: str, body: ProjetoTerracoBody, usuario_id: str = Depends(get_usuario_atual)):
    """Atualiza só os campos enviados. Se `linhas` vier, substitui todas as linhas do projeto."""
    with _cursor_terraco() as cur:
        talhao_id = _dono_projeto_terraco(cur, projeto_id, usuario_id)
        if not talhao_id:
            raise HTTPException(404, "Projeto não encontrado.")
        dados = body.model_dump(exclude_unset=True)
        if "nome" in dados and not (dados["nome"] or "").strip():
            raise HTTPException(400, "O nome do projeto não pode ficar vazio.")
        _checar_mdt_safra(cur, talhao_id, dados.get("mdt_id"), dados.get("safra_id"))
        sets, vals = [], []
        for campo in ("nome", "tipo", "responsavel", "safra_id", "mdt_id", "status"):
            if campo in dados:
                sets.append(f"{campo} = %s"); vals.append(dados[campo])
        for campo in ("parametros", "estado"):
            if campo in dados:
                sets.append(f"{campo} = %s"); vals.append(Json(dados[campo]))
        sets.append("atualizado_em = now()")
        cur.execute(f"UPDATE projetos_terraceamento SET {', '.join(sets)} WHERE id = %s;", (*vals, projeto_id))
        if body.linhas is not None:
            cur.execute("DELETE FROM linhas_terraco WHERE projeto_id = %s;", (projeto_id,))
            for l in body.linhas:
                pts = [c for c in l.coords if len(c) >= 3 and all(math.isfinite(v) for v in c[:3])]
                if len(pts) < 2:
                    continue
                geo = _json_mod.dumps({"type": "LineString", "coordinates": [[c[0], c[1], c[2]] for c in pts]})
                cur.execute("""INSERT INTO linhas_terraco (projeto_id, numero, tipo, cota, gradiente_pct, gradiente_medido,
                                   sentido, comprimento_m, declividade_media, alertas, geom)
                               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s, ST_SetSRID(ST_GeomFromGeoJSON(%s),4326));""",
                            (projeto_id, l.numero, l.tipo, l.cota, l.gradiente_pct, l.gradiente_medido, l.sentido,
                             l.comprimento_m, l.declividade_media, Json(l.alertas), geo))
        cur.execute("SELECT count(*) AS n, COALESCE(sum(comprimento_m),0) AS total FROM linhas_terraco WHERE projeto_id = %s;", (projeto_id,))
        r = cur.fetchone()
    return {"salvo": True, "n_linhas": r["n"], "comprimento_total_m": float(r["total"])}


@app.delete("/terraceamento/{projeto_id}")
def excluir_projeto_terraco(projeto_id: str, usuario_id: str = Depends(get_usuario_atual)):
    with _cursor_terraco() as cur:
        if not _dono_projeto_terraco(cur, projeto_id, usuario_id):
            raise HTTPException(404, "Projeto não encontrado.")
        cur.execute("SELECT nome FROM projetos_terraceamento WHERE id = %s;", (projeto_id,))
        nome = cur.fetchone()["nome"]
        cur.execute("DELETE FROM projetos_terraceamento WHERE id = %s;", (projeto_id,))
    return {"excluido": True, "nome": nome}


@app.get("/terraceamento/{projeto_id}/geojson")
def projeto_terraco_geojson(projeto_id: str, usuario_id: str = Depends(get_usuario_atual)):
    """Linhas do projeto como GeoJSON (lon, lat, cota) — para QGIS ou outros sistemas."""
    with _cursor_terraco() as cur:
        if not _dono_projeto_terraco(cur, projeto_id, usuario_id):
            raise HTTPException(404, "Projeto não encontrado.")
        cur.execute("""SELECT numero, tipo, cota, gradiente_pct, gradiente_medido, sentido, comprimento_m,
                              declividade_media, alertas, ST_AsGeoJSON(geom)::json AS g
                       FROM linhas_terraco WHERE projeto_id = %s ORDER BY numero;""", (projeto_id,))
        rows = cur.fetchall()
    return {"type": "FeatureCollection", "features": [
        {"type": "Feature", "geometry": r.pop("g"), "properties": r} for r in rows]}


# ============================================================
# Semeadura em nível — projetos próprios (separados do terraceamento)
# As linhas guia são calculadas no app; aqui ficam os parâmetros, o resumo e o GeoJSON gerado.
# Tabela: migracoes/009_semeadura_nivel.sql
# ============================================================
SEMEADURA_DICA_SQL = ("A tabela de semeadura em nível ainda não existe no banco. Rode no SQL Editor do Supabase "
                      "o conteúdo do arquivo migracoes/009_semeadura_nivel.sql.")


@contextmanager
def _cursor_semeadura():
    try:
        with get_cursor() as cur:
            yield cur
    except psycopg2.errors.UndefinedTable:
        raise HTTPException(409, SEMEADURA_DICA_SQL)


def _dono_projeto_semeadura(cur, projeto_id: str, usuario_id: str):
    cur.execute("""SELECT ps.talhao_id FROM projetos_semeadura_nivel ps JOIN talhoes t ON t.id = ps.talhao_id
                   JOIN fazendas f ON f.id = t.fazenda_id JOIN propriedades p ON p.id = f.propriedade_id
                   WHERE ps.id = %s AND p.usuario_id = %s;""", (projeto_id, usuario_id))
    r = cur.fetchone()
    return r["talhao_id"] if r else None


class ProjetoSemeaduraBody(BaseModel):
    nome: str | None = None
    responsavel: str | None = None
    safra_id: str | None = None
    mdt_id: str | None = None
    terraceamento_id: str | None = None
    parametros: dict | None = None
    resumo: dict | None = None
    linhas: dict | None = None


SEM_CAMPOS = ("ps.id, ps.talhao_id, ps.safra_id, ps.mdt_id, ps.terraceamento_id, ps.nome, ps.responsavel, "
              "ps.parametros, ps.resumo, ps.criado_em, ps.atualizado_em, "
              "(SELECT nome FROM projetos_terraceamento pt WHERE pt.id = ps.terraceamento_id) AS terraceamento_nome, "
              "(SELECT s.nome FROM safras s WHERE s.id = ps.safra_id) AS safra_nome")


def _checar_terraco_ref(cur, talhao_id, terraceamento_id):
    if terraceamento_id:
        cur.execute("SELECT 1 FROM projetos_terraceamento WHERE id = %s AND talhao_id = %s;", (terraceamento_id, talhao_id))
        if not cur.fetchone():
            raise HTTPException(400, "O projeto de terraceamento informado não pertence a este talhão.")


@app.get("/talhoes/{talhao_id}/semeadura-nivel")
def listar_projetos_semeadura(talhao_id: str, usuario_id: str = Depends(get_usuario_atual)):
    with _cursor_semeadura() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        cur.execute(f"SELECT {SEM_CAMPOS} FROM projetos_semeadura_nivel ps WHERE ps.talhao_id = %s ORDER BY ps.atualizado_em DESC;", (talhao_id,))
        return cur.fetchall()


@app.post("/talhoes/{talhao_id}/semeadura-nivel")
def criar_projeto_semeadura(talhao_id: str, body: ProjetoSemeaduraBody, usuario_id: str = Depends(get_usuario_atual)):
    if not (body.nome or "").strip():
        raise HTTPException(400, "Dê um nome ao projeto.")
    with _cursor_semeadura() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        _checar_mdt_safra(cur, talhao_id, body.mdt_id, body.safra_id)
        _checar_terraco_ref(cur, talhao_id, body.terraceamento_id)
        cur.execute("""INSERT INTO projetos_semeadura_nivel (talhao_id, safra_id, mdt_id, terraceamento_id, nome, responsavel, parametros)
                       VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING id;""",
                    (talhao_id, body.safra_id, body.mdt_id, body.terraceamento_id, body.nome.strip()[:200],
                     (body.responsavel or "")[:200], Json(body.parametros or {})))
        pid = cur.fetchone()["id"]
        cur.execute(f"SELECT {SEM_CAMPOS} FROM projetos_semeadura_nivel ps WHERE ps.id = %s;", (pid,))
        return cur.fetchone()


@app.get("/semeadura-nivel/{projeto_id}")
def obter_projeto_semeadura(projeto_id: str, usuario_id: str = Depends(get_usuario_atual)):
    with _cursor_semeadura() as cur:
        if not _dono_projeto_semeadura(cur, projeto_id, usuario_id):
            raise HTTPException(404, "Projeto não encontrado.")
        cur.execute(f"SELECT {SEM_CAMPOS} FROM projetos_semeadura_nivel ps WHERE ps.id = %s;", (projeto_id,))
        return cur.fetchone()


@app.put("/semeadura-nivel/{projeto_id}")
def salvar_projeto_semeadura(projeto_id: str, body: ProjetoSemeaduraBody, usuario_id: str = Depends(get_usuario_atual)):
    """Atualiza só os campos enviados."""
    with _cursor_semeadura() as cur:
        talhao_id = _dono_projeto_semeadura(cur, projeto_id, usuario_id)
        if not talhao_id:
            raise HTTPException(404, "Projeto não encontrado.")
        dados = body.model_dump(exclude_unset=True)
        if "nome" in dados and not (dados["nome"] or "").strip():
            raise HTTPException(400, "O nome do projeto não pode ficar vazio.")
        _checar_mdt_safra(cur, talhao_id, dados.get("mdt_id"), dados.get("safra_id"))
        _checar_terraco_ref(cur, talhao_id, dados.get("terraceamento_id"))
        sets, vals = [], []
        for campo in ("nome", "responsavel", "safra_id", "mdt_id", "terraceamento_id"):
            if campo in dados:
                sets.append(f"{campo} = %s"); vals.append(dados[campo])
        for campo in ("parametros", "resumo", "linhas"):
            if campo in dados:
                sets.append(f"{campo} = %s"); vals.append(Json(dados[campo]) if dados[campo] is not None else None)
        sets.append("atualizado_em = now()")
        cur.execute(f"UPDATE projetos_semeadura_nivel SET {', '.join(sets)} WHERE id = %s;", (*vals, projeto_id))
    return {"salvo": True}


class CopiaSemeaduraBody(BaseModel):
    safra_id: str | None = None
    nome: str | None = None


@app.post("/semeadura-nivel/{projeto_id}/copiar")
def copiar_projeto_semeadura(projeto_id: str, body: CopiaSemeaduraBody, usuario_id: str = Depends(get_usuario_atual)):
    """Duplica o projeto (referência, plantadeira, linhas) para outra safra do mesmo talhão."""
    with _cursor_semeadura() as cur:
        talhao_id = _dono_projeto_semeadura(cur, projeto_id, usuario_id)
        if not talhao_id:
            raise HTTPException(404, "Projeto não encontrado.")
        _checar_mdt_safra(cur, talhao_id, None, body.safra_id)
        cur.execute("""INSERT INTO projetos_semeadura_nivel (talhao_id, safra_id, mdt_id, terraceamento_id, nome, responsavel, parametros, resumo, linhas)
                       SELECT talhao_id, %s, mdt_id, terraceamento_id, COALESCE(NULLIF(%s, ''), nome || ' (cópia)'), responsavel, parametros, resumo, linhas
                       FROM projetos_semeadura_nivel WHERE id = %s RETURNING id;""",
                    (body.safra_id, (body.nome or "").strip()[:200], projeto_id))
        novo = cur.fetchone()["id"]
        cur.execute(f"SELECT {SEM_CAMPOS} FROM projetos_semeadura_nivel ps WHERE ps.id = %s;", (novo,))
        return cur.fetchone()


@app.delete("/semeadura-nivel/{projeto_id}")
def excluir_projeto_semeadura(projeto_id: str, usuario_id: str = Depends(get_usuario_atual)):
    with _cursor_semeadura() as cur:
        if not _dono_projeto_semeadura(cur, projeto_id, usuario_id):
            raise HTTPException(404, "Projeto não encontrado.")
        cur.execute("DELETE FROM projetos_semeadura_nivel WHERE id = %s RETURNING nome;", (projeto_id,))
        nome = cur.fetchone()["nome"]
    return {"excluido": True, "nome": nome}


@app.get("/semeadura-nivel/{projeto_id}/geojson")
def projeto_semeadura_geojson(projeto_id: str, usuario_id: str = Depends(get_usuario_atual)):
    """Linhas guia geradas (WGS 84) — para QGIS ou outros sistemas."""
    with _cursor_semeadura() as cur:
        if not _dono_projeto_semeadura(cur, projeto_id, usuario_id):
            raise HTTPException(404, "Projeto não encontrado.")
        cur.execute("SELECT linhas FROM projetos_semeadura_nivel WHERE id = %s;", (projeto_id,))
        g = cur.fetchone()["linhas"]
    return g or {"type": "FeatureCollection", "features": []}



# ============================================================
# Taxa variável de sementes — zonas por sobreposição ponderada de camadas
# O app monta as zonas numa grade (lon/lat) e envia a grade; aqui ela vira polígonos
# (WGS 84) recortados pelo talhão, para o mapa, os relatórios e o shapefile da plantadeira.
# Tabela: migracoes/012_taxa_variavel_sementes.sql
# ============================================================
TVS_DICA_SQL = ("A tabela de taxa variável de sementes ainda não existe. Rode migracoes/012_taxa_variavel_sementes.sql "
                "no SQL Editor do Supabase.")


@contextmanager
def _cursor_tvs():
    try:
        with get_cursor() as cur:
            yield cur
    except psycopg2.errors.UndefinedTable:
        raise HTTPException(409, TVS_DICA_SQL)


def _dono_tvs(cur, tvs_id: str, usuario_id: str):
    cur.execute("""SELECT x.talhao_id FROM prescricoes_sementes x JOIN talhoes t ON t.id = x.talhao_id
                   JOIN fazendas f ON f.id = t.fazenda_id JOIN propriedades p ON p.id = f.propriedade_id
                   WHERE x.id = %s AND p.usuario_id = %s;""", (tvs_id, usuario_id))
    r = cur.fetchone()
    return r["talhao_id"] if r else None


class TvsBody(BaseModel):
    nome: str | None = None
    safra_id: str | None = None
    cultura: str | None = None
    cultivar: str | None = None
    parametros: dict | None = None
    zonas: list | None = None
    totais: dict | None = None
    raster: dict | None = None


TVS_CAMPOS = ("x.id, x.talhao_id, x.safra_id, x.nome, x.cultura, x.cultivar, x.parametros, x.zonas, x.totais, x.geojson, "
              "x.criado_em, x.atualizado_em, (SELECT nome FROM safras s WHERE s.id = x.safra_id) AS safra_nome")


def tvs_poligonos(raster: dict, talhao_geojson: dict, zonas: list):
    """Grade de zonas → FeatureCollection de polígonos (um MultiPolygon por zona), recortada pelo talhão.
    raster: {cols, rows, lon0, lat0, dlon, dlat, z: [0 = fora, 1..N]} com (lon0, lat0) no canto noroeste."""
    from shapely.geometry import box, mapping
    from shapely.ops import unary_union
    cols, rows = int(raster["cols"]), int(raster["rows"])
    lon0, lat0, dlon, dlat = float(raster["lon0"]), float(raster["lat0"]), float(raster["dlon"]), float(raster["dlat"])
    z = raster["z"]
    if cols <= 0 or rows <= 0 or len(z) != cols * rows or cols * rows > 2_000_000:
        raise HTTPException(400, "Grade das zonas inválida.")
    campo = shp_shape(talhao_geojson)
    if not campo.is_valid:
        campo = campo.buffer(0)
    # corridas horizontais por linha e, depois, corridas iguais em linhas seguidas viram um retângulo só
    abertos, caixas = {}, {}
    for r in range(rows + 1):
        corr = set()
        if r < rows:
            base, c = r * cols, 0
            while c < cols:
                v = z[base + c]
                if v:
                    c1 = c
                    while c1 + 1 < cols and z[base + c1 + 1] == v:
                        c1 += 1
                    corr.add((c, c1, int(v)))
                    c = c1 + 1
                else:
                    c += 1
        for k in list(abertos):
            if k not in corr:
                c0, c1, v = k
                caixas.setdefault(v, []).append(box(lon0 + c0 * dlon, lat0 - r * dlat, lon0 + (c1 + 1) * dlon, lat0 - abertos.pop(k) * dlat))
        for k in corr:
            abertos.setdefault(k, r)
    props = {int(zz.get("zona", 0)): zz for zz in (zonas or []) if isinstance(zz, dict)}
    feats = []
    for v in sorted(caixas):
        g = unary_union(caixas[v]).intersection(campo)
        if g.is_empty:
            continue
        g = g.simplify(0)
        p = props.get(v, {})
        feats.append({"type": "Feature", "geometry": mapping(g),
                      "properties": {"zona": v, "taxa_ha": p.get("taxa_ha"), "taxa_m": p.get("taxa_m"), "area_ha": p.get("area_ha")}})
    return {"type": "FeatureCollection", "features": feats}


def _tvs_gerar_geo(cur, talhao_id, raster, zonas):
    cur.execute("SELECT ST_AsGeoJSON(geom)::json AS g FROM talhoes WHERE id = %s;", (talhao_id,))
    t = cur.fetchone()
    if not t or not t["g"]:
        raise HTTPException(400, "O talhão não tem limite cadastrado.")
    return tvs_poligonos(raster, t["g"], zonas)


@app.get("/talhoes/{talhao_id}/sementes")
def listar_tvs(talhao_id: str, usuario_id: str = Depends(get_usuario_atual)):
    with _cursor_tvs() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        cur.execute(f"SELECT {TVS_CAMPOS} FROM prescricoes_sementes x WHERE x.talhao_id = %s ORDER BY x.atualizado_em DESC;", (talhao_id,))
        return cur.fetchall()


@app.post("/talhoes/{talhao_id}/sementes")
def criar_tvs(talhao_id: str, body: TvsBody, usuario_id: str = Depends(get_usuario_atual)):
    if not (body.nome or "").strip():
        raise HTTPException(400, "Dê um nome à prescrição.")
    with _cursor_tvs() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        geo = _tvs_gerar_geo(cur, talhao_id, body.raster, body.zonas) if body.raster else None
        cur.execute("""INSERT INTO prescricoes_sementes (talhao_id, safra_id, nome, cultura, cultivar, parametros, zonas, totais, raster, geojson)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id;""",
                    (talhao_id, body.safra_id, body.nome.strip()[:200], (body.cultura or "")[:120], (body.cultivar or "")[:120],
                     Json(body.parametros or {}), Json(body.zonas or []), Json(body.totais or {}),
                     Json(body.raster) if body.raster else None, Json(geo) if geo else None))
        tid = cur.fetchone()["id"]
        cur.execute(f"SELECT {TVS_CAMPOS} FROM prescricoes_sementes x WHERE x.id = %s;", (tid,))
        return cur.fetchone()


@app.get("/sementes/{tvs_id}")
def obter_tvs(tvs_id: str, usuario_id: str = Depends(get_usuario_atual)):
    with _cursor_tvs() as cur:
        if not _dono_tvs(cur, tvs_id, usuario_id):
            raise HTTPException(404, "Prescrição não encontrada.")
        cur.execute(f"SELECT {TVS_CAMPOS}, x.raster FROM prescricoes_sementes x WHERE x.id = %s;", (tvs_id,))
        return cur.fetchone()


@app.put("/sementes/{tvs_id}")
def salvar_tvs(tvs_id: str, body: TvsBody, usuario_id: str = Depends(get_usuario_atual)):
    with _cursor_tvs() as cur:
        talhao_id = _dono_tvs(cur, tvs_id, usuario_id)
        if not talhao_id:
            raise HTTPException(404, "Prescrição não encontrada.")
        dados = body.model_dump(exclude_unset=True)
        if "nome" in dados and not (dados["nome"] or "").strip():
            raise HTTPException(400, "O nome não pode ficar vazio.")
        sets, vals = [], []
        for campo in ("nome", "safra_id", "cultura", "cultivar"):
            if campo in dados:
                sets.append(f"{campo} = %s"); vals.append(dados[campo])
        for campo in ("parametros", "zonas", "totais", "raster"):
            if campo in dados:
                sets.append(f"{campo} = %s"); vals.append(Json(dados[campo]) if dados[campo] is not None else None)
        if "raster" in dados or "zonas" in dados:
            raster = dados.get("raster")
            if raster is None and "raster" not in dados:
                cur.execute("SELECT raster FROM prescricoes_sementes WHERE id = %s;", (tvs_id,))
                raster = cur.fetchone()["raster"]
            zonas = dados.get("zonas")
            if zonas is None:
                cur.execute("SELECT zonas FROM prescricoes_sementes WHERE id = %s;", (tvs_id,))
                zonas = cur.fetchone()["zonas"]
            geo = _tvs_gerar_geo(cur, talhao_id, raster, zonas) if raster else None
            sets.append("geojson = %s"); vals.append(Json(geo) if geo else None)
        sets.append("atualizado_em = now()")
        cur.execute(f"UPDATE prescricoes_sementes SET {', '.join(sets)} WHERE id = %s;", (*vals, tvs_id))
        cur.execute(f"SELECT {TVS_CAMPOS} FROM prescricoes_sementes x WHERE x.id = %s;", (tvs_id,))
        return cur.fetchone()


@app.delete("/sementes/{tvs_id}")
def excluir_tvs(tvs_id: str, usuario_id: str = Depends(get_usuario_atual)):
    with _cursor_tvs() as cur:
        if not _dono_tvs(cur, tvs_id, usuario_id):
            raise HTTPException(404, "Prescrição não encontrada.")
        cur.execute("DELETE FROM prescricoes_sementes WHERE id = %s RETURNING nome;", (tvs_id,))
        return {"excluido": True, "nome": cur.fetchone()["nome"]}


@app.get("/sementes/{tvs_id}/shapefile")
def tvs_shapefile(tvs_id: str, usuario_id: str = Depends(get_usuario_atual)):
    """Shapefile de polígonos (WGS 84) com a taxa de cada zona, para o monitor da plantadeira."""
    with _cursor_tvs() as cur:
        if not _dono_tvs(cur, tvs_id, usuario_id):
            raise HTTPException(404, "Prescrição não encontrada.")
        cur.execute("""SELECT x.nome, x.cultura, x.cultivar, x.geojson, x.parametros, t.nome AS talhao
                       FROM prescricoes_sementes x JOIN talhoes t ON t.id = x.talhao_id WHERE x.id = %s;""", (tvs_id,))
        row = cur.fetchone()
    fc = row["geojson"] or {}
    feats = fc.get("features") or []
    if not feats:
        raise HTTPException(400, "Esta prescrição ainda não tem zonas geradas. Abra, gere as zonas e salve.")
    shp_buf, shx_buf, dbf_buf = io.BytesIO(), io.BytesIO(), io.BytesIO()
    w = pyshp.Writer(shp=shp_buf, shx=shx_buf, dbf=dbf_buf, shapeType=pyshp.POLYGON)
    w.field("ZONA", "N", size=4, decimal=0)
    w.field("SEM_HA", "N", size=12, decimal=0)
    w.field("MIL_HA", "N", size=10, decimal=1)
    w.field("SEM_M", "N", size=8, decimal=2)
    w.field("AREA_HA", "N", size=10, decimal=2)
    w.field("CULTURA", "C", size=40)
    w.field("CULTIVAR", "C", size=60)
    w.field("TALHAO", "C", size=60)
    for f in feats:
        g, p = f["geometry"], f["properties"]
        polys = g["coordinates"] if g["type"] == "MultiPolygon" else [g["coordinates"]] if g["type"] == "Polygon" else []
        if not polys:
            continue
        aneis = []
        for poly in polys:
            for i, anel in enumerate(poly):
                pts = [tuple(c[:2]) for c in anel]
                area2 = sum(pts[k][0] * pts[k + 1][1] - pts[k + 1][0] * pts[k][1] for k in range(len(pts) - 1))
                horario = area2 < 0
                if (i == 0) != horario:   # externo no sentido horário, furos no anti-horário
                    pts = pts[::-1]
                aneis.append(pts)
        w.poly(aneis)
        th = float(p.get("taxa_ha") or 0)
        w.record(ZONA=int(p.get("zona") or 0), SEM_HA=round(th), MIL_HA=round(th / 1000, 1), SEM_M=round(float(p.get("taxa_m") or 0), 2),
                 AREA_HA=round(float(p.get("area_ha") or 0), 2), CULTURA=(row["cultura"] or "")[:40], CULTIVAR=(row["cultivar"] or "")[:60], TALHAO=(row["talhao"] or "")[:60])
    w.close()
    import re as _re
    base = "sementes_" + (_re.sub(r"[^A-Za-z0-9_-]+", "_", row["nome"] or "prescricao").strip("_") or "prescricao")
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{base}.shp", shp_buf.getvalue()); zf.writestr(f"{base}.shx", shx_buf.getvalue())
        zf.writestr(f"{base}.dbf", dbf_buf.getvalue()); zf.writestr(f"{base}.prj", WKT_WGS84); zf.writestr(f"{base}.cpg", "UTF-8")
    from fastapi.responses import Response
    return Response(content=zbuf.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{base}.zip"'})


# ============================================================
# Cadastros básicos: safras, culturas e cultivares, fertilizantes e corretivos
# Cada usuário tem os seus. Tabelas: migracoes/003_cadastros_basicos.sql
# ============================================================
from datetime import date as _date

CADASTROS_DICA_SQL = ("As tabelas de cadastros básicos ainda não existem no banco. Rode no SQL Editor do Supabase "
                      "o conteúdo do arquivo migracoes/003_cadastros_basicos.sql.")


@contextmanager
def _cursor_cad():
    try:
        with get_cursor() as cur:
            yield cur
    except psycopg2.errors.UndefinedTable:
        raise HTTPException(409, CADASTROS_DICA_SQL)
    except psycopg2.errors.UniqueViolation:
        raise HTTPException(409, "Já existe um cadastro com esse nome.")


def _cadastros(cur, usuario_id):
    cur.execute("""SELECT s.id, s.nome, s.data_inicio, s.data_fim,
                          (SELECT count(*) FROM safras t WHERE t.cad_safra_id = s.id) AS n_talhoes
                   FROM cad_safras s WHERE s.usuario_id = %s ORDER BY s.nome DESC;""", (usuario_id,))
    safras = cur.fetchall()
    cur.execute("SELECT id, nome FROM cad_culturas WHERE usuario_id = %s ORDER BY lower(nome);", (usuario_id,))
    culturas = cur.fetchall()
    cur.execute("""SELECT cv.id, cv.cultura_id, cv.nome, cv.ciclo FROM cad_cultivares cv
                   JOIN cad_culturas c ON c.id = cv.cultura_id WHERE c.usuario_id = %s ORDER BY lower(cv.nome);""", (usuario_id,))
    cultivares = cur.fetchall()
    for c in culturas:
        c["cultivares"] = [cv for cv in cultivares if cv["cultura_id"] == c["id"]]
    cur.execute("""SELECT id, tipo, nome, n, p2o5, k2o, s, cao, mgo, prnt FROM cad_insumos
                   WHERE usuario_id = %s ORDER BY tipo, lower(nome);""", (usuario_id,))
    return {"safras": safras, "culturas": culturas, "insumos": cur.fetchall()}


@app.get("/cadastros")
def listar_cadastros(usuario_id: str = Depends(get_usuario_atual)):
    """Todos os cadastros básicos do usuário numa chamada só."""
    with _cursor_cad() as cur:
        return _cadastros(cur, usuario_id)


CULTURAS_PADRAO = ["Soja", "Milho", "Trigo", "Aveia", "Feijão", "Arroz", "Sorgo", "Canola", "Cevada", "Azevém"]
INSUMOS_PADRAO = [
    ("fertilizante", "Ureia", 45, 0, 0, 0, 0, 0, None),
    ("fertilizante", "MAP (11-52-00)", 11, 52, 0, 1, 0, 0, None),
    ("fertilizante", "DAP (18-46-00)", 18, 46, 0, 0, 0, 0, None),
    ("fertilizante", "Superfosfato Simples (SSP)", 0, 18, 0, 12, 0, 0, None),
    ("fertilizante", "Superfosfato Triplo (TSP)", 0, 41, 0, 1, 0, 0, None),
    ("fertilizante", "Cloreto de Potássio (KCl)", 0, 0, 60, 0, 0, 0, None),
    ("fertilizante", "Sulfato de Amônio", 21, 0, 0, 24, 0, 0, None),
    ("fertilizante", "NPK 05-20-20", 5, 20, 20, 0, 0, 0, None),
    ("corretivo", "Calcário dolomítico (PRNT 80%)", 0, 0, 0, 0, 28, 14, 80),
    ("corretivo", "Calcário calcítico (PRNT 85%)", 0, 0, 0, 0, 45, 3, 85),
    ("corretivo", "Calcário filler (PRNT 95%)", 0, 0, 0, 0, 30, 15, 95),
]


@app.post("/cadastros/padrao")
def carregar_cadastros_padrao(usuario_id: str = Depends(get_usuario_atual)):
    """Preenche listas vazias com valores de referência: safras atual e seguinte, culturas e insumos comuns."""
    hoje = _date.today()
    ano = hoje.year if hoje.month >= 7 else hoje.year - 1
    with _cursor_cad() as cur:
        cur.execute("SELECT count(*) AS n FROM cad_safras WHERE usuario_id = %s;", (usuario_id,))
        if cur.fetchone()["n"] == 0:
            for a in (ano, ano + 1):
                cur.execute("""INSERT INTO cad_safras (usuario_id, nome, data_inicio, data_fim) VALUES (%s,%s,%s,%s)
                               ON CONFLICT DO NOTHING;""", (usuario_id, f"{a}/{str(a + 1)[-2:]}", _date(a, 7, 1), _date(a + 1, 6, 30)))
        cur.execute("SELECT count(*) AS n FROM cad_culturas WHERE usuario_id = %s;", (usuario_id,))
        if cur.fetchone()["n"] == 0:
            for c in CULTURAS_PADRAO:
                cur.execute("INSERT INTO cad_culturas (usuario_id, nome) VALUES (%s,%s) ON CONFLICT DO NOTHING;", (usuario_id, c))
        cur.execute("SELECT count(*) AS n FROM cad_insumos WHERE usuario_id = %s;", (usuario_id,))
        if cur.fetchone()["n"] == 0:
            for t in INSUMOS_PADRAO:
                cur.execute("""INSERT INTO cad_insumos (usuario_id, tipo, nome, n, p2o5, k2o, s, cao, mgo, prnt)
                               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING;""", (usuario_id, *t))
        return _cadastros(cur, usuario_id)


class CadSafraBody(BaseModel):
    nome: str
    data_inicio: _date | None = None
    data_fim: _date | None = None


class CadCulturaBody(BaseModel):
    nome: str


class CadCultivarBody(BaseModel):
    cultura_id: str
    nome: str
    ciclo: str = ""


class CadInsumoBody(BaseModel):
    tipo: Literal["fertilizante", "corretivo"]
    nome: str
    n: float = 0
    p2o5: float = 0
    k2o: float = 0
    s: float = 0
    cao: float = 0
    mgo: float = 0
    prnt: float | None = None


def _nome_ok(nome: str) -> str:
    nome = (nome or "").strip()
    if not nome:
        raise HTTPException(400, "Informe o nome.")
    return nome[:200]


def _garantias_ok(b: "CadInsumoBody"):
    for k in ("n", "p2o5", "k2o", "s", "cao", "mgo"):
        if not 0 <= getattr(b, k) <= 100:
            raise HTTPException(400, "As garantias devem ficar entre 0 e 100%.")
    if b.tipo == "corretivo" and (b.prnt is None or not 0 < b.prnt <= 150):
        raise HTTPException(400, "Informe o PRNT do corretivo (%).")


@app.post("/cadastros/safras")
def criar_cad_safra(body: CadSafraBody, usuario_id: str = Depends(get_usuario_atual)):
    if body.data_inicio and body.data_fim and body.data_fim < body.data_inicio:
        raise HTTPException(400, "A data de fim é anterior à de início.")
    with _cursor_cad() as cur:
        cur.execute("""INSERT INTO cad_safras (usuario_id, nome, data_inicio, data_fim) VALUES (%s,%s,%s,%s)
                       RETURNING id, nome, data_inicio, data_fim;""", (usuario_id, _nome_ok(body.nome), body.data_inicio, body.data_fim))
        return cur.fetchone()


@app.put("/cadastros/safras/{cid}")
def editar_cad_safra(cid: str, body: CadSafraBody, usuario_id: str = Depends(get_usuario_atual)):
    if body.data_inicio and body.data_fim and body.data_fim < body.data_inicio:
        raise HTTPException(400, "A data de fim é anterior à de início.")
    nome = _nome_ok(body.nome)
    with _cursor_cad() as cur:
        cur.execute("""UPDATE cad_safras SET nome = %s, data_inicio = %s, data_fim = %s WHERE id = %s AND usuario_id = %s
                       RETURNING id, nome, data_inicio, data_fim;""", (nome, body.data_inicio, body.data_fim, cid, usuario_id))
        r = cur.fetchone()
        if not r:
            raise HTTPException(404, "Safra não encontrada.")
        cur.execute("UPDATE safras SET nome = %s WHERE cad_safra_id = %s;", (nome, cid))   # mantém os talhões coerentes
        return r


@app.delete("/cadastros/safras/{cid}")
def excluir_cad_safra(cid: str, usuario_id: str = Depends(get_usuario_atual)):
    with _cursor_cad() as cur:
        cur.execute("SELECT nome FROM cad_safras WHERE id = %s AND usuario_id = %s;", (cid, usuario_id))
        r = cur.fetchone()
        if not r:
            raise HTTPException(404, "Safra não encontrada.")
        cur.execute("SELECT count(*) AS n FROM safras WHERE cad_safra_id = %s;", (cid,))
        n = cur.fetchone()["n"]
        if n:
            raise HTTPException(409, f"A safra {r['nome']} está em uso em {n} talhão(ões). Exclua a safra nesses talhões antes.")
        cur.execute("DELETE FROM cad_safras WHERE id = %s;", (cid,))
        return {"excluido": True}


@app.post("/cadastros/culturas")
def criar_cad_cultura(body: CadCulturaBody, usuario_id: str = Depends(get_usuario_atual)):
    with _cursor_cad() as cur:
        cur.execute("INSERT INTO cad_culturas (usuario_id, nome) VALUES (%s,%s) RETURNING id, nome;", (usuario_id, _nome_ok(body.nome)))
        return {**cur.fetchone(), "cultivares": []}


@app.put("/cadastros/culturas/{cid}")
def editar_cad_cultura(cid: str, body: CadCulturaBody, usuario_id: str = Depends(get_usuario_atual)):
    nome = _nome_ok(body.nome)
    with _cursor_cad() as cur:
        cur.execute("UPDATE cad_culturas SET nome = %s WHERE id = %s AND usuario_id = %s RETURNING id, nome;", (nome, cid, usuario_id))
        r = cur.fetchone()
        if not r:
            raise HTTPException(404, "Cultura não encontrada.")
        cur.execute("UPDATE safras SET cultura = %s WHERE cultura_id = %s;", (nome, cid))
        return r


@app.delete("/cadastros/culturas/{cid}")
def excluir_cad_cultura(cid: str, usuario_id: str = Depends(get_usuario_atual)):
    """Exclui a cultura e as cultivares dela. As safras dos talhões guardam o nome em texto."""
    with _cursor_cad() as cur:
        cur.execute("DELETE FROM cad_culturas WHERE id = %s AND usuario_id = %s RETURNING nome;", (cid, usuario_id))
        if not cur.fetchone():
            raise HTTPException(404, "Cultura não encontrada.")
        return {"excluido": True}


def _dono_cultura(cur, cultura_id, usuario_id):
    cur.execute("SELECT 1 FROM cad_culturas WHERE id = %s AND usuario_id = %s;", (cultura_id, usuario_id))
    return cur.fetchone() is not None


@app.post("/cadastros/cultivares")
def criar_cad_cultivar(body: CadCultivarBody, usuario_id: str = Depends(get_usuario_atual)):
    with _cursor_cad() as cur:
        if not _dono_cultura(cur, body.cultura_id, usuario_id):
            raise HTTPException(404, "Cultura não encontrada.")
        cur.execute("""INSERT INTO cad_cultivares (cultura_id, nome, ciclo) VALUES (%s,%s,%s)
                       RETURNING id, cultura_id, nome, ciclo;""", (body.cultura_id, _nome_ok(body.nome), body.ciclo.strip()[:100]))
        return cur.fetchone()


@app.put("/cadastros/cultivares/{cid}")
def editar_cad_cultivar(cid: str, body: CadCultivarBody, usuario_id: str = Depends(get_usuario_atual)):
    nome = _nome_ok(body.nome)
    with _cursor_cad() as cur:
        if not _dono_cultura(cur, body.cultura_id, usuario_id):
            raise HTTPException(404, "Cultura não encontrada.")
        cur.execute("""UPDATE cad_cultivares cv SET nome = %s, ciclo = %s, cultura_id = %s
                       FROM cad_culturas c WHERE cv.id = %s AND c.id = cv.cultura_id AND c.usuario_id = %s
                       RETURNING cv.id, cv.cultura_id, cv.nome, cv.ciclo;""",
                    (nome, body.ciclo.strip()[:100], body.cultura_id, cid, usuario_id))
        r = cur.fetchone()
        if not r:
            raise HTTPException(404, "Cultivar não encontrada.")
        cur.execute("UPDATE safras SET cultivar = %s WHERE cultivar_id = %s;", (nome, cid))
        return r


@app.delete("/cadastros/cultivares/{cid}")
def excluir_cad_cultivar(cid: str, usuario_id: str = Depends(get_usuario_atual)):
    with _cursor_cad() as cur:
        cur.execute("""DELETE FROM cad_cultivares cv USING cad_culturas c
                       WHERE cv.id = %s AND c.id = cv.cultura_id AND c.usuario_id = %s RETURNING cv.id;""", (cid, usuario_id))
        if not cur.fetchone():
            raise HTTPException(404, "Cultivar não encontrada.")
        return {"excluido": True}


INSUMO_CAMPOS = "id, tipo, nome, n, p2o5, k2o, s, cao, mgo, prnt"


@app.post("/cadastros/insumos")
def criar_cad_insumo(body: CadInsumoBody, usuario_id: str = Depends(get_usuario_atual)):
    _garantias_ok(body)
    with _cursor_cad() as cur:
        cur.execute(f"""INSERT INTO cad_insumos (usuario_id, tipo, nome, n, p2o5, k2o, s, cao, mgo, prnt)
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING {INSUMO_CAMPOS};""",
                    (usuario_id, body.tipo, _nome_ok(body.nome), body.n, body.p2o5, body.k2o, body.s, body.cao, body.mgo,
                     body.prnt if body.tipo == "corretivo" else None))
        return cur.fetchone()


@app.put("/cadastros/insumos/{cid}")
def editar_cad_insumo(cid: str, body: CadInsumoBody, usuario_id: str = Depends(get_usuario_atual)):
    _garantias_ok(body)
    with _cursor_cad() as cur:
        cur.execute(f"""UPDATE cad_insumos SET tipo=%s, nome=%s, n=%s, p2o5=%s, k2o=%s, s=%s, cao=%s, mgo=%s, prnt=%s
                        WHERE id = %s AND usuario_id = %s RETURNING {INSUMO_CAMPOS};""",
                    (body.tipo, _nome_ok(body.nome), body.n, body.p2o5, body.k2o, body.s, body.cao, body.mgo,
                     body.prnt if body.tipo == "corretivo" else None, cid, usuario_id))
        r = cur.fetchone()
        if not r:
            raise HTTPException(404, "Insumo não encontrado.")
        return r


@app.delete("/cadastros/insumos/{cid}")
def excluir_cad_insumo(cid: str, usuario_id: str = Depends(get_usuario_atual)):
    with _cursor_cad() as cur:
        cur.execute("DELETE FROM cad_insumos WHERE id = %s AND usuario_id = %s RETURNING id;", (cid, usuario_id))
        if not cur.fetchone():
            raise HTTPException(404, "Insumo não encontrado.")
        return {"excluido": True}


# ============================================================
# Manejo: operações no talhão (semeadura, adubação, pulverização, colheita, outras)
# Tabela: migracoes/004_manejo.sql. Campos comuns em colunas; as informações técnicas
# de cada tipo ficam em `dados` (jsonb), montadas pelo app.
# ============================================================
MANEJO_DICA_SQL = ("A tabela de operações de manejo ainda não existe no banco. Rode no SQL Editor do Supabase "
                   "o conteúdo do arquivo migracoes/004_manejo.sql.")
import json as _json_op


@contextmanager
def _cursor_manejo():
    try:
        with get_cursor() as cur:
            yield cur
    except psycopg2.errors.UndefinedTable:
        raise HTTPException(409, MANEJO_DICA_SQL)


class OperacaoBody(BaseModel):
    tipo: Literal["semeadura", "adubacao", "pulverizacao", "colheita", "outra"]
    status: Literal["planejada", "realizada"] = "realizada"
    data_inicio: _date
    data_fim: _date | None = None
    safra_id: str | None = None
    cad_safra_id: str | None = None     # safra dos cadastros básicos (preferido): vincula/cria a safra do talhão
    area_ha: float | None = None
    responsavel: str = ""
    operador: str = ""
    maquina: str = ""
    custo_ha: float | None = None
    observacoes: str = ""
    dados: dict = {}


def _validar_operacao(b: OperacaoBody):
    if b.data_fim and b.data_fim < b.data_inicio:
        raise HTTPException(400, "A data de término é anterior à de início.")
    if b.area_ha is not None and not 0 < b.area_ha < 100000:
        raise HTTPException(400, "Área inválida.")
    if b.custo_ha is not None and b.custo_ha < 0:
        raise HTTPException(400, "O custo não pode ser negativo.")
    if len(_json_op.dumps(b.dados)) > 20000:
        raise HTTPException(400, "Informações técnicas grandes demais.")


OP_CAMPOS = ("id, talhao_id, safra_id, tipo, status, data_inicio, data_fim, area_ha, responsavel, operador, maquina, "
             "custo_ha, observacoes, dados, criado_em, atualizado_em")


def _dono_operacao(cur, op_id: str, usuario_id: str):
    cur.execute("""SELECT o.talhao_id FROM operacoes o JOIN talhoes t ON t.id = o.talhao_id
                   JOIN fazendas f ON f.id = t.fazenda_id JOIN propriedades p ON p.id = f.propriedade_id
                   WHERE o.id = %s AND p.usuario_id = %s;""", (op_id, usuario_id))
    r = cur.fetchone()
    return r["talhao_id"] if r else None


import uuid as _uuid_mod


def _resolver_safra_operacao(cur, talhao_id, usuario_id, body: OperacaoBody):
    """
    Devolve o safra_id do talhão para a operação. Com cad_safra_id (safra dos cadastros básicos),
    usa a safra do talhão já ligada a ela — ou com o mesmo nome — e cria se ainda não existir.
    Numa semeadura, preenche a cultura/cultivar da safra do talhão se ela estiver sem.
    """
    def _uuid_ok(v):
        try: _uuid_mod.UUID(str(v)); return True
        except (ValueError, TypeError): return False
    if not body.cad_safra_id:
        if body.safra_id and not _uuid_ok(body.safra_id):
            raise HTTPException(400, "Safra inválida.")
        _checar_safra_talhao(cur, talhao_id, body.safra_id)
        return body.safra_id
    if not _uuid_ok(body.cad_safra_id):
        raise HTTPException(400, "Safra inválida.")
    cur.execute("SELECT id, nome, data_inicio FROM cad_safras WHERE id = %s AND usuario_id = %s;", (body.cad_safra_id, usuario_id))
    cad = cur.fetchone()
    if not cad:
        raise HTTPException(400, "Safra não encontrada nos cadastros básicos.")
    cur.execute("""SELECT id, cad_safra_id, coalesce(cultura, '') AS cultura FROM safras
                   WHERE talhao_id = %s AND (cad_safra_id = %s OR (cad_safra_id IS NULL AND nome = %s))
                   ORDER BY cad_safra_id IS NULL LIMIT 1;""", (talhao_id, cad["id"], cad["nome"]))
    s = cur.fetchone()
    if s:
        sid = s["id"]
        if not s["cad_safra_id"]:
            cur.execute("UPDATE safras SET cad_safra_id = %s WHERE id = %s;", (cad["id"], sid))
        cultura_atual = s["cultura"]
    else:
        cur.execute("INSERT INTO safras (talhao_id, nome, data_inicio, cad_safra_id) VALUES (%s,%s,%s,%s) RETURNING id;",
                    (talhao_id, cad["nome"], cad["data_inicio"], cad["id"]))
        sid = cur.fetchone()["id"]; cultura_atual = ""
    d = body.dados or {}
    if body.tipo == "semeadura" and d.get("cultura") and not cultura_atual:
        cid = d.get("cultura_id") if _uuid_ok(d.get("cultura_id")) else None
        vid = d.get("cultivar_id") if _uuid_ok(d.get("cultivar_id")) else None
        if cid:
            cur.execute("SELECT 1 FROM cad_culturas WHERE id = %s AND usuario_id = %s;", (cid, usuario_id))
            if not cur.fetchone(): cid = vid = None
        if vid:
            cur.execute("SELECT 1 FROM cad_cultivares WHERE id = %s AND cultura_id = %s;", (vid, cid))
            if not cur.fetchone(): vid = None
        cur.execute("UPDATE safras SET cultura = %s, cultivar = %s, cultura_id = %s, cultivar_id = %s WHERE id = %s;",
                    (str(d["cultura"])[:120], str(d.get("cultivar") or "")[:120], cid, vid, sid))
    return sid


def _checar_safra_talhao(cur, talhao_id, safra_id):
    if safra_id:
        cur.execute("SELECT 1 FROM safras WHERE id = %s AND talhao_id = %s;", (safra_id, talhao_id))
        if not cur.fetchone():
            raise HTTPException(400, "A safra informada não pertence a este talhão.")


@app.get("/talhoes/{talhao_id}/operacoes")
def listar_operacoes(talhao_id: str, safra_id: str | None = None, usuario_id: str = Depends(get_usuario_atual)):
    with _cursor_manejo() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        if safra_id:
            cur.execute(f"SELECT {OP_CAMPOS} FROM operacoes WHERE talhao_id = %s AND safra_id = %s ORDER BY data_inicio DESC, criado_em DESC;", (talhao_id, safra_id))
        else:
            cur.execute(f"SELECT {OP_CAMPOS} FROM operacoes WHERE talhao_id = %s ORDER BY data_inicio DESC, criado_em DESC;", (talhao_id,))
        return cur.fetchall()


@app.post("/talhoes/{talhao_id}/operacoes")
def criar_operacao(talhao_id: str, body: OperacaoBody, usuario_id: str = Depends(get_usuario_atual)):
    _validar_operacao(body)
    with _cursor_manejo() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        safra_id = _resolver_safra_operacao(cur, talhao_id, usuario_id, body)
        cur.execute(f"""INSERT INTO operacoes (talhao_id, safra_id, tipo, status, data_inicio, data_fim, area_ha, responsavel,
                                               operador, maquina, custo_ha, observacoes, dados)
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING {OP_CAMPOS};""",
                    (talhao_id, safra_id, body.tipo, body.status, body.data_inicio, body.data_fim, body.area_ha,
                     body.responsavel.strip()[:200], body.operador.strip()[:200], body.maquina.strip()[:200],
                     body.custo_ha, body.observacoes.strip()[:4000], Json(body.dados)))
        return cur.fetchone()


@app.put("/operacoes/{op_id}")
def editar_operacao(op_id: str, body: OperacaoBody, usuario_id: str = Depends(get_usuario_atual)):
    _validar_operacao(body)
    with _cursor_manejo() as cur:
        talhao_id = _dono_operacao(cur, op_id, usuario_id)
        if not talhao_id:
            raise HTTPException(404, "Operação não encontrada.")
        safra_id = _resolver_safra_operacao(cur, talhao_id, usuario_id, body)
        cur.execute(f"""UPDATE operacoes SET safra_id=%s, tipo=%s, status=%s, data_inicio=%s, data_fim=%s, area_ha=%s,
                               responsavel=%s, operador=%s, maquina=%s, custo_ha=%s, observacoes=%s, dados=%s, atualizado_em=now()
                        WHERE id = %s RETURNING {OP_CAMPOS};""",
                    (safra_id, body.tipo, body.status, body.data_inicio, body.data_fim, body.area_ha,
                     body.responsavel.strip()[:200], body.operador.strip()[:200], body.maquina.strip()[:200],
                     body.custo_ha, body.observacoes.strip()[:4000], Json(body.dados), op_id))
        return cur.fetchone()


@app.delete("/operacoes/{op_id}")
def excluir_operacao(op_id: str, usuario_id: str = Depends(get_usuario_atual)):
    with _cursor_manejo() as cur:
        if not _dono_operacao(cur, op_id, usuario_id):
            raise HTTPException(404, "Operação não encontrada.")
        cur.execute("DELETE FROM operacoes WHERE id = %s;", (op_id,))
    return {"excluido": True}


@app.get("/propriedades/{propriedade_id}/culturas")
def mapa_culturas(propriedade_id: str, usuario_id: str = Depends(get_usuario_atual)):
    """
    Semeaduras lançadas no Manejo para todos os talhões do produtor, agrupáveis por safra —
    alimenta o mapa de culturas do Dashboard. Também devolve a lista de safras disponíveis
    (cadastro básico + safras já vinculadas aos talhões).
    """
    with get_cursor() as cur:
        if not _dono_propriedade(cur, propriedade_id, usuario_id):
            raise HTTPException(404, "Produtor não encontrado.")
        cur.execute("SELECT to_regclass('cad_safras') IS NOT NULL AS c, to_regclass('operacoes') IS NOT NULL AS o;")
        tem = cur.fetchone()
        if not tem["o"]:
            raise HTTPException(409, MANEJO_DICA_SQL)
        nome_safra = "coalesce(cs.nome, s.nome)" if tem["c"] else "s.nome"
        join_cs = "LEFT JOIN cad_safras cs ON cs.id = s.cad_safra_id" if tem["c"] else ""
        cur.execute(f"""
            SELECT o.id, o.talhao_id, {nome_safra} AS safra, o.status, o.data_inicio, o.area_ha,
                   coalesce(nullif(o.dados->>'cultura', ''), s.cultura, '') AS cultura,
                   coalesce(nullif(o.dados->>'cultivar', ''), '') AS cultivar
            FROM operacoes o
            JOIN talhoes t ON t.id = o.talhao_id
            JOIN fazendas f ON f.id = t.fazenda_id
            LEFT JOIN safras s ON s.id = o.safra_id {join_cs}
            WHERE f.propriedade_id = %s AND o.tipo = 'semeadura'
            ORDER BY o.data_inicio;
        """, (propriedade_id,))
        sem = cur.fetchall()
        cur.execute(f"""
            SELECT DISTINCT {nome_safra} AS nome FROM safras s {join_cs}
            JOIN talhoes t ON t.id = s.talhao_id JOIN fazendas f ON f.id = t.fazenda_id
            WHERE f.propriedade_id = %s
        """, (propriedade_id,))
        nomes = {r["nome"] for r in cur.fetchall() if r["nome"]}
        if tem["c"]:
            cur.execute("SELECT nome FROM cad_safras WHERE usuario_id = %s;", (usuario_id,))
            nomes |= {r["nome"] for r in cur.fetchall()}
    for r in sem:
        r["data_inicio"] = r["data_inicio"].isoformat() if r["data_inicio"] else None
        r["area_ha"] = float(r["area_ha"]) if r["area_ha"] is not None else None
        r["safra"] = r["safra"] or ""
    nomes |= {r["safra"] for r in sem if r["safra"]}
    return {"safras": sorted(nomes, reverse=True), "semeaduras": sem,
            "sem_safra": any(not r["safra"] for r in sem)}


# ============================================================
# Repositório de prescrições — histórico do que foi prescrito por talhão, safra e cultura
# ============================================================
PRESC_DICA_SQL = "A tabela de prescrições ainda não existe. Rode migracoes/005_prescricoes.sql no SQL Editor do Supabase."


@contextmanager
def _cursor_presc():
    try:
        with get_cursor() as cur:
            yield cur
    except psycopg2.errors.UndefinedTable:
        raise HTTPException(409, PRESC_DICA_SQL)


class PrescricaoBody(BaseModel):
    nome: str
    tipo: Literal["P", "K", "calcario"]
    cad_safra_id: str | None = None
    amostras_safra_id: str | None = None
    cultura: str = ""
    produto: str = ""
    parametros: dict = {}
    zonas: list[dict] = []
    totais: dict = {}


PRESC_CAMPOS = ("p.id, p.talhao_id, p.safra_id, p.amostras_safra_id, p.safra_nome, p.cultura, p.nome, p.tipo, p.produto, "
                "p.parametros, p.zonas, p.totais, p.criado_em")


def _safra_do_talhao_por_cad(cur, talhao_id, usuario_id, cad_safra_id):
    """Safra do talhão ligada à safra dos cadastros básicos (cria se ainda não existir). Devolve (id, nome)."""
    try:
        _uuid_mod.UUID(str(cad_safra_id))
    except (ValueError, TypeError):
        raise HTTPException(400, "Safra inválida.")
    cur.execute("SELECT id, nome, data_inicio FROM cad_safras WHERE id = %s AND usuario_id = %s;", (cad_safra_id, usuario_id))
    cad = cur.fetchone()
    if not cad:
        raise HTTPException(400, "Safra não encontrada nos cadastros básicos.")
    cur.execute("""SELECT id, cad_safra_id FROM safras
                   WHERE talhao_id = %s AND (cad_safra_id = %s OR (cad_safra_id IS NULL AND nome = %s))
                   ORDER BY cad_safra_id IS NULL LIMIT 1;""", (talhao_id, cad["id"], cad["nome"]))
    s = cur.fetchone()
    if s:
        if not s["cad_safra_id"]:
            cur.execute("UPDATE safras SET cad_safra_id = %s WHERE id = %s;", (cad["id"], s["id"]))
        return s["id"], cad["nome"]
    cur.execute("INSERT INTO safras (talhao_id, nome, data_inicio, cad_safra_id) VALUES (%s,%s,%s,%s) RETURNING id;",
                (talhao_id, cad["nome"], cad["data_inicio"], cad["id"]))
    return cur.fetchone()["id"], cad["nome"]


def _presc_saida(r):
    r = dict(r)
    r["criado_em"] = r["criado_em"].isoformat() if r.get("criado_em") else None
    return r


@app.get("/talhoes/{talhao_id}/prescricoes")
def listar_prescricoes(talhao_id: str, usuario_id: str = Depends(get_usuario_atual)):
    with _cursor_presc() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        cur.execute(f"SELECT {PRESC_CAMPOS} FROM prescricoes p WHERE p.talhao_id = %s ORDER BY p.criado_em DESC;", (talhao_id,))
        return [_presc_saida(r) for r in cur.fetchall()]


@app.get("/propriedades/{propriedade_id}/prescricoes")
def listar_prescricoes_produtor(propriedade_id: str, usuario_id: str = Depends(get_usuario_atual)):
    """Todas as prescrições dos talhões do produtor (para relatórios), sem as zonas."""
    with _cursor_presc() as cur:
        if not _dono_propriedade(cur, propriedade_id, usuario_id):
            raise HTTPException(404, "Produtor não encontrado.")
        cur.execute("""SELECT p.id, p.talhao_id, t.nome AS talhao, p.safra_nome, p.cultura, p.nome, p.tipo, p.produto,
                              p.parametros, p.totais, p.criado_em
                       FROM prescricoes p JOIN talhoes t ON t.id = p.talhao_id JOIN fazendas f ON f.id = t.fazenda_id
                       WHERE f.propriedade_id = %s ORDER BY p.criado_em DESC;""", (propriedade_id,))
        return [_presc_saida(r) for r in cur.fetchall()]


@app.post("/talhoes/{talhao_id}/prescricoes")
def salvar_prescricao(talhao_id: str, body: PrescricaoBody, usuario_id: str = Depends(get_usuario_atual)):
    nome = body.nome.strip()[:200]
    if not nome:
        raise HTTPException(400, "Dê um nome à prescrição.")
    if not body.zonas:
        raise HTTPException(400, "A prescrição não tem zonas.")
    if len(body.zonas) > 5000:
        raise HTTPException(400, "Zonas demais.")
    with _cursor_presc() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        safra_id, safra_nome = (None, "")
        if body.cad_safra_id:
            safra_id, safra_nome = _safra_do_talhao_por_cad(cur, talhao_id, usuario_id, body.cad_safra_id)
        amostras = body.amostras_safra_id or None
        if amostras:
            try:
                _uuid_mod.UUID(str(amostras))
            except (ValueError, TypeError):
                raise HTTPException(400, "Safra das amostras inválida.")
            _checar_safra_talhao(cur, talhao_id, amostras)
        cur.execute(f"""INSERT INTO prescricoes (talhao_id, safra_id, amostras_safra_id, safra_nome, cultura, nome, tipo, produto,
                                                  parametros, zonas, totais)
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING {PRESC_CAMPOS.replace('p.', '')};""",
                    (talhao_id, safra_id, amostras, safra_nome, body.cultura.strip()[:120], nome, body.tipo,
                     body.produto.strip()[:200], Json(body.parametros), Json(body.zonas), Json(body.totais)))
        return _presc_saida(cur.fetchone())


@app.delete("/prescricoes/{presc_id}")
def excluir_prescricao(presc_id: str, usuario_id: str = Depends(get_usuario_atual)):
    try:
        _uuid_mod.UUID(presc_id)
    except ValueError:
        raise HTTPException(404, "Prescrição não encontrada.")
    with _cursor_presc() as cur:
        cur.execute("SELECT talhao_id FROM prescricoes WHERE id = %s;", (presc_id,))
        r = cur.fetchone()
        if not r or not _dono_talhao(cur, r["talhao_id"], usuario_id):
            raise HTTPException(404, "Prescrição não encontrada.")
        cur.execute("DELETE FROM prescricoes WHERE id = %s;", (presc_id,))
    return {"excluido": True}


# ============================================================
# Física e Biologia do Solo
#  - valores de laboratório digitados por ponto amostral (mesmas tabelas das análises químicas)
#  - penetrometria (compactação) e indicadores de campo: migracoes/006_fisica_biologia.sql
# ============================================================
SOLO_DICA_SQL = "As tabelas de Física e Biologia do Solo ainda não existem. Rode migracoes/006_fisica_biologia.sql no SQL Editor do Supabase."


@contextmanager
def _cursor_solo():
    try:
        with get_cursor() as cur:
            yield cur
    except psycopg2.errors.UndefinedTable:
        raise HTTPException(409, SOLO_DICA_SQL)


def _uuid_valido(v, msg="Identificador inválido."):
    try:
        _uuid_mod.UUID(str(v))
    except (ValueError, TypeError):
        raise HTTPException(400, msg)


class ValorAmostra(BaseModel):
    numero_ponto: str
    atributo: str
    valor: float | None = None
    unidade: str = ""


class ValoresAmostrasBody(BaseModel):
    safra_id: str | None = None
    valores: list[ValorAmostra]


@app.put("/talhoes/{talhao_id}/amostras/valores")
def gravar_valores_amostras(talhao_id: str, body: ValoresAmostrasBody, usuario_id: str = Depends(get_usuario_atual)):
    """Grava (ou apaga, com valor vazio) resultados por ponto amostral — digitação de física e biologia do solo."""
    if len(body.valores) > 20000:
        raise HTTPException(400, "Valores demais de uma vez.")
    with get_cursor() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        if body.safra_id:
            _uuid_valido(body.safra_id, "Safra inválida.")
            cur.execute("SELECT id, numero_ponto FROM amostras WHERE talhao_id = %s AND safra_id = %s;", (talhao_id, body.safra_id))
        else:
            cur.execute("SELECT id, numero_ponto FROM amostras WHERE talhao_id = %s AND safra_id IS NULL;", (talhao_id,))
        pontos = {str(r["numero_ponto"]): r["id"] for r in cur.fetchall()}
        gravados = apagados = 0
        for v in body.valores:
            aid = pontos.get(str(v.numero_ponto))
            atributo = v.atributo.strip()[:120]
            if not aid or not atributo:
                continue
            cur.execute("DELETE FROM analises_laboratoriais WHERE amostra_id = %s AND atributo = %s;", (aid, atributo))
            if v.valor is None:
                apagados += cur.rowcount
                continue
            cur.execute("INSERT INTO analises_laboratoriais (amostra_id, atributo, valor, unidade) VALUES (%s,%s,%s,%s);",
                        (aid, atributo, v.valor, v.unidade.strip()[:30]))
            gravados += 1
    return {"gravados": gravados, "apagados": apagados}


class PenetrometriaBody(BaseModel):
    nome: str
    safra_id: str | None = None
    cad_safra_id: str | None = None     # safra dos cadastros básicos (vincula/cria a safra do talhão)
    data: _date | None = None
    origem: str = ""
    umidade: str = ""
    pontos: list[dict]


@app.get("/talhoes/{talhao_id}/penetrometria")
def listar_penetrometria(talhao_id: str, usuario_id: str = Depends(get_usuario_atual)):
    with _cursor_solo() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        cur.execute("""SELECT p.id, p.talhao_id, p.safra_id, s.nome AS safra_nome, p.nome, p.data, p.origem, p.umidade, p.pontos, p.criado_em
                       FROM penetrometria p LEFT JOIN safras s ON s.id = p.safra_id
                       WHERE p.talhao_id = %s ORDER BY coalesce(p.data, p.criado_em::date) DESC, p.criado_em DESC;""", (talhao_id,))
        return cur.fetchall()


@app.post("/talhoes/{talhao_id}/penetrometria")
def salvar_penetrometria(talhao_id: str, body: PenetrometriaBody, usuario_id: str = Depends(get_usuario_atual)):
    nome = body.nome.strip()[:200]
    if not nome:
        raise HTTPException(400, "Dê um nome ao levantamento.")
    if not body.pontos or len(body.pontos) > 5000:
        raise HTTPException(400, "O levantamento precisa ter entre 1 e 5000 pontos.")
    pontos = []
    for i, p in enumerate(body.pontos):
        try:
            lat, lon = float(p["lat"]), float(p["lon"])
            leit = [[float(a), float(b)] for a, b in p.get("leituras", []) if b is not None]
        except (KeyError, TypeError, ValueError):
            raise HTTPException(400, f"Ponto {i + 1} inválido: precisa de lat, lon e leituras [profundidade, MPa].")
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            raise HTTPException(400, f"Ponto {i + 1}: coordenadas fora do intervalo.")
        if not leit:
            continue
        pontos.append({"id": str(p.get("id") or i + 1)[:40], "lat": lat, "lon": lon, "leituras": leit[:200]})
    if not pontos:
        raise HTTPException(400, "Nenhum ponto com leituras.")
    with _cursor_solo() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        if body.cad_safra_id:
            body.safra_id = _safra_do_talhao_por_cad(cur, talhao_id, usuario_id, body.cad_safra_id)[0]
        elif body.safra_id:
            _uuid_valido(body.safra_id, "Safra inválida.")
            _checar_safra_talhao(cur, talhao_id, body.safra_id)
        cur.execute("""INSERT INTO penetrometria (talhao_id, safra_id, nome, data, origem, umidade, pontos)
                       VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING id, talhao_id, safra_id, nome, data, origem, umidade, pontos, criado_em;""",
                    (talhao_id, body.safra_id, nome, body.data, body.origem.strip()[:200], body.umidade.strip()[:60], Json(pontos)))
        return cur.fetchone()


class SafraCadBody(BaseModel):
    cad_safra_id: str | None = None


@app.patch("/penetrometria/{pid}")
def mudar_safra_penetrometria(pid: str, body: SafraCadBody, usuario_id: str = Depends(get_usuario_atual)):
    """Troca a safra de um levantamento já importado."""
    _uuid_valido(pid)
    with _cursor_solo() as cur:
        cur.execute("SELECT talhao_id FROM penetrometria WHERE id = %s;", (pid,))
        r = cur.fetchone()
        if not r or not _dono_talhao(cur, r["talhao_id"], usuario_id):
            raise HTTPException(404, "Levantamento não encontrado.")
        sid = _safra_do_talhao_por_cad(cur, r["talhao_id"], usuario_id, body.cad_safra_id)[0] if body.cad_safra_id else None
        cur.execute("UPDATE penetrometria SET safra_id = %s WHERE id = %s;", (sid, pid))
    return {"safra_id": sid}


@app.delete("/penetrometria/{pid}")
def excluir_penetrometria(pid: str, usuario_id: str = Depends(get_usuario_atual)):
    _uuid_valido(pid)
    with _cursor_solo() as cur:
        cur.execute("SELECT talhao_id FROM penetrometria WHERE id = %s;", (pid,))
        r = cur.fetchone()
        if not r or not _dono_talhao(cur, r["talhao_id"], usuario_id):
            raise HTTPException(404, "Levantamento não encontrado.")
        cur.execute("DELETE FROM penetrometria WHERE id = %s;", (pid,))
    return {"excluido": True}


class IndicadorCampoBody(BaseModel):
    data: _date
    safra_id: str | None = None
    cad_safra_id: str | None = None
    ponto: str = ""
    lat: float | None = None
    lon: float | None = None
    minhocas: float | None = None
    vess: float | None = None
    cobertura: float | None = None
    palhada: float | None = None
    observacoes: str = ""


IND_CAMPOS = "id, talhao_id, safra_id, data, ponto, lat, lon, minhocas, vess, cobertura, palhada, observacoes"


def _validar_indicador(b: IndicadorCampoBody):
    if b.vess is not None and not 1 <= b.vess <= 5:
        raise HTTPException(400, "O escore VESS vai de 1 a 5.")
    if b.cobertura is not None and not 0 <= b.cobertura <= 100:
        raise HTTPException(400, "A cobertura do solo vai de 0 a 100%.")
    for n, v in (("minhocas", b.minhocas), ("palhada", b.palhada)):
        if v is not None and v < 0:
            raise HTTPException(400, f"Valor negativo em {n}.")
    if (b.lat is None) != (b.lon is None) or (b.lat is not None and not (-90 <= b.lat <= 90 and -180 <= b.lon <= 180)):
        raise HTTPException(400, "Informe latitude e longitude válidas (ou deixe as duas vazias).")


@app.get("/talhoes/{talhao_id}/indicadores-campo")
def listar_indicadores_campo(talhao_id: str, usuario_id: str = Depends(get_usuario_atual)):
    with _cursor_solo() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        cur.execute(f"""SELECT {', '.join('i.' + c.strip() for c in IND_CAMPOS.split(','))}, s.nome AS safra_nome
                        FROM indicadores_campo i LEFT JOIN safras s ON s.id = i.safra_id
                        WHERE i.talhao_id = %s ORDER BY i.data DESC, i.ponto;""", (talhao_id,))
        return cur.fetchall()


@app.post("/talhoes/{talhao_id}/indicadores-campo")
def criar_indicador_campo(talhao_id: str, body: IndicadorCampoBody, usuario_id: str = Depends(get_usuario_atual)):
    _validar_indicador(body)
    with _cursor_solo() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        if body.cad_safra_id:
            body.safra_id = _safra_do_talhao_por_cad(cur, talhao_id, usuario_id, body.cad_safra_id)[0]
        elif body.safra_id:
            _uuid_valido(body.safra_id, "Safra inválida."); _checar_safra_talhao(cur, talhao_id, body.safra_id)
        cur.execute(f"""INSERT INTO indicadores_campo (talhao_id, safra_id, data, ponto, lat, lon, minhocas, vess, cobertura, palhada, observacoes)
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING {IND_CAMPOS};""",
                    (talhao_id, body.safra_id, body.data, body.ponto.strip()[:60], body.lat, body.lon, body.minhocas, body.vess,
                     body.cobertura, body.palhada, body.observacoes.strip()[:2000]))
        return cur.fetchone()


def _dono_indicador(cur, iid, usuario_id):
    _uuid_valido(iid)
    cur.execute("SELECT talhao_id FROM indicadores_campo WHERE id = %s;", (iid,))
    r = cur.fetchone()
    return r["talhao_id"] if r and _dono_talhao(cur, r["talhao_id"], usuario_id) else None


@app.put("/indicadores-campo/{iid}")
def editar_indicador_campo(iid: str, body: IndicadorCampoBody, usuario_id: str = Depends(get_usuario_atual)):
    _validar_indicador(body)
    with _cursor_solo() as cur:
        talhao_id = _dono_indicador(cur, iid, usuario_id)
        if not talhao_id:
            raise HTTPException(404, "Registro não encontrado.")
        if body.cad_safra_id:
            body.safra_id = _safra_do_talhao_por_cad(cur, talhao_id, usuario_id, body.cad_safra_id)[0]
        elif body.safra_id:
            _uuid_valido(body.safra_id, "Safra inválida."); _checar_safra_talhao(cur, talhao_id, body.safra_id)
        cur.execute(f"""UPDATE indicadores_campo SET safra_id=%s, data=%s, ponto=%s, lat=%s, lon=%s, minhocas=%s, vess=%s, cobertura=%s,
                               palhada=%s, observacoes=%s WHERE id = %s RETURNING {IND_CAMPOS};""",
                    (body.safra_id, body.data, body.ponto.strip()[:60], body.lat, body.lon, body.minhocas, body.vess, body.cobertura,
                     body.palhada, body.observacoes.strip()[:2000], iid))
        return cur.fetchone()


@app.delete("/indicadores-campo/{iid}")
def excluir_indicador_campo(iid: str, usuario_id: str = Depends(get_usuario_atual)):
    with _cursor_solo() as cur:
        if not _dono_indicador(cur, iid, usuario_id):
            raise HTTPException(404, "Registro não encontrado.")
        cur.execute("DELETE FROM indicadores_campo WHERE id = %s;", (iid,))
    return {"excluido": True}


# ---------- Conversão de coordenadas (arquivos de campo em qualquer sistema) ----------
# Sistemas usados no Brasil, por zona UTM: SIRGAS 2000, WGS 84, SAD 69 e Córrego Alegre.
def _crs_candidatos(zona):
    zonas = [z for z in (zona - 1, zona, zona + 1) if 18 <= z <= 25]
    c = []
    for z in zonas:
        c.append((31960 + z, f"SIRGAS 2000 / UTM {z}S"))
        c.append((32700 + z, f"WGS 84 / UTM {z}S"))
        if 18 <= z <= 25:
            c.append((29170 + z, f"SAD69 / UTM {z}S"))
        if 21 <= z <= 25:
            c.append((22500 + z, f"Córrego Alegre / UTM {z}S"))
    return c


def _converter_para_talhao(x, y, poly, epsg=None):
    """
    Converte X/Y para lon/lat (WGS84). Com epsg, usa ele. Sem epsg, testa os sistemas mais usados no Brasil
    (zona do talhão e vizinhas) e escolhe o que deixa mais pontos dentro do talhão — e, no empate, mais perto do centro.
    """
    from pyproj import Transformer
    from shapely.geometry import Point
    from shapely.prepared import prep
    x, y = np.asarray(x, float), np.asarray(y, float)
    c = poly.centroid
    area = prep(poly.buffer(0.0005))       # ~50 m de folga na borda
    def avaliar(lon, lat):
        lon, lat = np.asarray(lon), np.asarray(lat)
        if not (np.isfinite(lon).all() and np.isfinite(lat).all()):
            return -1, 1e9
        dentro = sum(area.contains(Point(a, b)) for a, b in zip(lon, lat))
        return dentro, float(np.median(np.hypot(lon - c.x, lat - c.y)))
    # graus decimais (possivelmente com latitude e longitude trocadas)
    if epsg is None and np.all(np.abs(x) <= 180) and np.all(np.abs(y) <= 180):
        op = [(x, y, "Graus (longitude, latitude)"), (y, x, "Graus (latitude, longitude)")]
        op = [o for o in op if np.all(np.abs(o[1]) <= 90)]
        melhor = max(op, key=lambda o: (avaliar(o[0], o[1])[0], -avaliar(o[0], o[1])[1]))
        d, dist = avaliar(melhor[0], melhor[1])
        if dist > 0.5:
            raise HTTPException(422, "As coordenadas estão em graus, mas longe deste talhão. Confira se o arquivo é desta área.")
        return melhor[0], melhor[1], {"sistema": "WGS 84 / SIRGAS 2000 (graus)", "epsg": 4326, "detalhe": melhor[2], "dentro": int(d), "total": len(x)}
    zona = int((c.x + 180) // 6) + 1
    todos = dict(c for z in range(18, 26) for c in _crs_candidatos(z))
    cands = [(epsg, todos.get(epsg, f"EPSG:{epsg}"))] if epsg else _crs_candidatos(zona)
    resultados = []
    for cod, nome in cands:
        try:
            lon, lat = Transformer.from_crs(cod, 4326, always_xy=True).transform(x, y)
        except Exception:
            continue
        d, dist = avaliar(lon, lat)
        resultados.append((d, -dist, cod, nome, np.asarray(lon), np.asarray(lat)))
        # X e Y trocados também acontecem em planilhas
        try:
            lon2, lat2 = Transformer.from_crs(cod, 4326, always_xy=True).transform(y, x)
            d2, dist2 = avaliar(lon2, lat2)
            resultados.append((d2, -dist2, cod, nome + " (X e Y trocados)", np.asarray(lon2), np.asarray(lat2)))
        except Exception:
            pass
    if not resultados:
        raise HTTPException(422, f"Sistema de coordenadas EPSG:{epsg} inválido." if epsg else "Não consegui converter as coordenadas.")
    # entre os que deixam (quase) tantos pontos dentro quanto o melhor, fica o primeiro na ordem de preferência:
    # SIRGAS 2000 (oficial) > WGS 84 > SAD69 > Córrego Alegre, e sem troca de X/Y — o deslocamento entre datums é de dezenas de metros
    melhor_d = max(r[0] for r in resultados)
    if melhor_d > 0:
        empatados = [r for r in resultados if r[0] == melhor_d]                  # a lista já está na ordem de preferência
    else:
        empatados = sorted(resultados, key=lambda r: r[1], reverse=True)[:1]     # nenhum dentro: o mais perto
    d, negdist, cod, nome, lon, lat = empatados[0]
    if -negdist > 0.5:
        raise HTTPException(422, "Não achei um sistema de coordenadas em que os pontos caiam neste talhão. "
                                 "Escolha o sistema na lista (ex.: SIRGAS 2000 / UTM 22S) ou confira se o arquivo é desta área.")
    # SIRGAS 2000 e WGS 84 coincidem na prática; SAD69 e Córrego Alegre ficam a dezenas de metros — avisa quando a escolha é apertada
    alternativa = next((r for r in resultados if r[2] != cod and r[0] >= 0.9 * d and 'trocados' not in r[3] and not r[3].startswith('WGS')
                        and not (nome.startswith('WGS') and r[3].startswith('SIRGAS'))), None) if not epsg else None
    return lon, lat, {"sistema": nome, "epsg": cod, "dentro": int(d), "total": len(x),
                      "alternativa": alternativa[3] if alternativa else None}


class ConverterCoordBody(BaseModel):
    x: list[float]
    y: list[float]
    epsg: int | None = None


@app.post("/talhoes/{talhao_id}/coordenadas/converter")
def converter_coordenadas(talhao_id: str, body: ConverterCoordBody, usuario_id: str = Depends(get_usuario_atual)):
    """Converte coordenadas de um arquivo de campo (UTM, graus, qualquer EPSG) para latitude/longitude, reconhecendo o sistema pelo talhão."""
    if not body.x or len(body.x) != len(body.y) or len(body.x) > 20000:
        raise HTTPException(400, "Listas de coordenadas inválidas.")
    poly = _poligono_do_talhao(talhao_id, usuario_id)
    lon, lat, info = _converter_para_talhao(body.x, body.y, poly, body.epsg)
    return {"lon": [round(float(v), 8) for v in lon], "lat": [round(float(v), 8) for v in lat], **info}


@app.post("/utils/planilha_texto")
async def planilha_texto(arquivo: UploadFile = File(...), usuario_id: str = Depends(get_usuario_atual)):
    """Converte a primeira aba de uma planilha Excel (.xlsx/.xls) em texto separado por ';' (ponto como decimal),
    para os importadores que leem CSV no navegador (ex.: penetrometria)."""
    conteudo = await arquivo.read()
    if len(conteudo) > 20 * 1024 * 1024:
        raise HTTPException(400, "Planilha grande demais (máx. 20 MB).")
    try:
        df = pd.read_excel(io.BytesIO(conteudo), header=None, dtype=object)
    except ImportError:
        raise HTTPException(400, "Formato .xls antigo não suportado. No Excel, use Salvar como → Pasta de Trabalho do Excel (.xlsx) ou CSV.")
    except Exception as e:
        raise HTTPException(400, f"Não consegui ler a planilha: {e}")
    df = df.dropna(how="all").dropna(axis=1, how="all")
    def cel(v):
        if v is None or (isinstance(v, float) and np.isnan(v)):
            return ""
        if hasattr(v, "isoformat"):
            return v.isoformat()[:19]
        if isinstance(v, float) and v.is_integer():
            v = int(v)
        return str(v).replace(";", ",").replace("\n", " ").strip()
    linhas = [";".join(cel(v) for v in row) for row in df.itertuples(index=False)]
    return {"texto": "\n".join(linhas), "linhas": len(linhas)}


# =====================================================================================================
# MONITORAMENTO — NDVI (Sentinel-2) e MAPAS DE COLHEITA
# =====================================================================================================
# NDVI: imagens Sentinel-2 L2A do catálogo STAC Earth Search (AWS, público e gratuito, sem cadastro nem chave).
#   Para cada cena escolhida, lê só a janela do talhão (vermelho, infravermelho próximo e a classificação de cena SCL)
#   direto dos COGs, reprojeta para uma grade de ~10 m em graus, mascara nuvens/sombras pelo SCL e guarda a grade
#   (1 byte por pixel) e as estatísticas dentro do talhão.
# Colheita: arquivos exportados das colheitadeiras (shapefile em .zip, CSV/TXT, GeoJSON). Detecta o campo de
#   produtividade, umidade e velocidade, limpa os dados (zero, fora do talhão, velocidade anômala, outliers por
#   mediana/MAD), agrega em células de 10 m e preenche as falhas por IDW. Guarda a grade em kg/ha.
import base64 as _b64, io as _io, zipfile as _zip, csv as _csv, re as _re, os as _os

MONIT_DICA_SQL = "As tabelas de Monitoramento ainda não existem. Rode migracoes/008_monitoramento.sql no SQL Editor do Supabase."
NDVI_STAC = _os.environ.get("NDVI_STAC_URL", "https://earth-search.aws.element84.com/v1").rstrip("/")
NDVI_COLECAO = _os.environ.get("NDVI_COLECAO", "sentinel-2-l2a")
NDVI_RES_M = 10.0
MONIT_MAX_CEL = 1_500_000


@contextmanager
def _cursor_monit():
    try:
        with get_cursor() as cur:
            yield cur
    except psycopg2.errors.UndefinedTable:
        raise HTTPException(409, MONIT_DICA_SQL)


def _geom_talhao(cur, talhao_id):
    from shapely.geometry import shape
    cur.execute("SELECT ST_AsGeoJSON(geom)::json AS g FROM talhoes WHERE id = %s;", (talhao_id,))
    r = cur.fetchone()
    if not r or not r["g"]:
        raise HTTPException(400, "O talhão não tem polígono.")
    return shape(r["g"])


def _grade_talhao(geom, res_m=NDVI_RES_M, folga_m=20.0):
    """Grade regular em graus (~res_m) cobrindo o talhão. Devolve (transform, largura, altura, bounds)."""
    minx, miny, maxx, maxy = geom.bounds
    lat0 = (miny + maxy) / 2
    rlat = res_m / 111320.0
    rlon = res_m / (111320.0 * max(0.2, math.cos(math.radians(lat0))))
    fx, fy = folga_m / (111320.0 * max(0.2, math.cos(math.radians(lat0)))), folga_m / 111320.0
    minx, maxx, miny, maxy = minx - fx, maxx + fx, miny - fy, maxy + fy
    w, h = int(math.ceil((maxx - minx) / rlon)), int(math.ceil((maxy - miny) / rlat))
    if w * h > MONIT_MAX_CEL:
        raise HTTPException(400, "Talhão grande demais para a grade de 10 m.")
    return _GradeGeo(minx, maxy, rlon, rlat), w, h, [minx, maxy - h * rlat, minx + w * rlon, maxy]


class _GradeGeo:
    """Grade norte-acima: canto superior esquerdo (c, f) e pixel (a, e<0) — mesmos nomes do Affine."""
    def __init__(self, x0, y0, rx, ry):
        self.c, self.f, self.a, self.e, self.b, self.d = float(x0), float(y0), float(rx), -float(ry), 0.0, 0.0

    def centros(self, w, h):
        return self.c + (np.arange(w) + 0.5) * self.a, self.f + (np.arange(h) + 0.5) * self.e


def _mascara_talhao(geom, transform, w, h):
    """True nas células cujo centro está dentro do talhão."""
    xs, ys = transform.centros(w, h)
    X, Y = np.meshgrid(xs, ys)
    return shapely.contains_xy(geom, X, Y)


def _http_json(url, corpo=None, timeout=40):
    dados = _json_mod.dumps(corpo).encode() if corpo is not None else None
    req = urllib.request.Request(url, data=dados, headers={"User-Agent": "terranexo/1.0", "Content-Type": "application/json", "Accept": "application/geo+json, application/json"})
    try:
        import ssl, certifi
        ctx = ssl.create_default_context(cafile=certifi.where())
    except Exception:
        ctx = None
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return _json_mod.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raise HTTPException(502, f"O catálogo de imagens respondeu com erro {e.code}. Tente de novo em alguns minutos.")
    except (urllib.error.URLError, TimeoutError, OSError):
        raise HTTPException(502, "Não foi possível acessar o catálogo de imagens Sentinel-2 (Earth Search). Tente de novo em alguns minutos.")


def _ndvi_ativos(item):
    a = item.get("assets", {})
    def pega(*nomes):
        for n in nomes:
            if n in a and a[n].get("href"):
                return a[n]
        return None
    red, nir, scl = pega("red", "B04", "b04"), pega("nir", "B08", "b08"), pega("scl", "SCL")
    if not red or not nir:
        raise HTTPException(422, "A cena não tem as bandas vermelho e infravermelho próximo.")
    def esc(at):
        rb = (at.get("raster:bands") or [{}])[0]
        return float(rb.get("scale", 0.0001)), float(rb.get("offset", 0.0))
    return red, nir, scl, esc(red), esc(nir)


def _ler_banda_grade(href, transform, w, h, nearest=False):
    """Reamostra a banda (COG em UTM) na grade do talhão em graus. Lê só os blocos que cobrem o talhão."""
    from pyproj import Transformer
    xs, ys = transform.centros(w, h)
    X, Y = np.meshgrid(xs, ys)
    with CogLeitor(href) as c:
        if c.epsg == 4326:
            px, py = X, Y
        else:
            px, py = Transformer.from_crs(4326, c.epsg, always_xy=True).transform(X, Y)
        v = c.amostrar(px, py, "nearest" if nearest else "bilinear")
    return np.nan_to_num(v, nan=0.0)


def _b64_grade(arr):
    return _b64.b64encode(np.ascontiguousarray(arr).tobytes()).decode("ascii")


@app.get("/talhoes/{talhao_id}/ndvi/cenas")
def ndvi_cenas(talhao_id: str, inicio: _date, fim: _date, nuvem: float = 60, usuario_id: str = Depends(get_usuario_atual)):
    """Cenas Sentinel-2 que cobrem o talhão no período (uma por data: a de menos nuvem que cobre o talhão inteiro)."""
    from shapely.geometry import shape, mapping
    _uuid_valido(talhao_id)
    if fim < inicio:
        raise HTTPException(400, "A data final é anterior à inicial.")
    with _cursor_monit() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        geom = _geom_talhao(cur, talhao_id)
        cur.execute("SELECT cena_id FROM ndvi_imagens WHERE talhao_id = %s;", (talhao_id,))
        feitas = {r["cena_id"] for r in cur.fetchall()}
    corpo = {"collections": [NDVI_COLECAO], "intersects": mapping(geom.simplify(0.0002)),
             "datetime": f"{inicio.isoformat()}T00:00:00Z/{fim.isoformat()}T23:59:59Z", "limit": 200,
             "query": {"eo:cloud_cover": {"lte": max(0.0, min(100.0, nuvem))}}}
    itens, url, pag = [], f"{NDVI_STAC}/search", 0
    while url and pag < 5:
        r = _http_json(url, corpo)
        itens += r.get("features", [])
        prox = next((l for l in r.get("links", []) if l.get("rel") == "next"), None)
        if not prox:
            break
        url, corpo, pag = prox.get("href"), prox.get("body") or corpo, pag + 1
        if prox.get("method", "POST").upper() == "GET":
            corpo = None
    por_data = {}
    for it in itens:
        p = it.get("properties", {})
        dt = str(p.get("datetime", ""))[:10]
        if not dt:
            continue
        try:
            cobre = shape(it["geometry"]).contains(geom)
        except Exception:
            cobre = False
        cand = {"id": it["id"], "data": dt, "nuvem": round(float(p.get("eo:cloud_cover", 0) or 0), 1), "satelite": p.get("platform", ""),
                "cobre": cobre, "processada": it["id"] in feitas}
        atual = por_data.get(dt)
        if not atual or (cand["cobre"], -cand["nuvem"]) > (atual["cobre"], -atual["nuvem"]):
            por_data[dt] = cand
    return sorted(por_data.values(), key=lambda c: c["data"], reverse=True)


class NdviProcessarBody(BaseModel):
    cena_id: str


@app.post("/talhoes/{talhao_id}/ndvi")
def ndvi_processar(talhao_id: str, body: NdviProcessarBody, usuario_id: str = Depends(get_usuario_atual)):
    """Processa uma cena na hora (síncrono). O app usa /ndvi/lote, que roda em segundo plano."""
    _uuid_valido(talhao_id)
    if not _re.fullmatch(r"[A-Za-z0-9_.\-]{5,120}", body.cena_id or ""):
        raise HTTPException(400, "Cena inválida.")
    with _cursor_monit() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        geom = _geom_talhao(cur, talhao_id)
    return _ndvi_processar_cena(talhao_id, body.cena_id, geom)


def _ndvi_processar_cena(talhao_id, cena_id, geom):
    """Baixa a janela do talhão de uma cena, calcula o NDVI com máscara de nuvens e guarda a grade e as estatísticas."""
    item = _http_json(f"{NDVI_STAC}/collections/{NDVI_COLECAO}/items/{urllib.parse.quote(cena_id)}")
    red, nir, scl, (sr, orr), (sn, on) = _ndvi_ativos(item)
    tr, w, h, bounds = _grade_talhao(geom)
    try:
        r_dn = _ler_banda_grade(red["href"], tr, w, h).astype("float32")
        n_dn = _ler_banda_grade(nir["href"], tr, w, h).astype("float32")
        s = _ler_banda_grade(scl["href"], tr, w, h, nearest=True) if scl else None
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(502, f"Não foi possível ler a imagem desta cena ({type(e).__name__}). Tente outra data ou de novo em alguns minutos.")
    dentro = _mascara_talhao(geom, tr, w, h)
    rr, nn = r_dn * sr + orr, n_dn * sn + on
    with np.errstate(divide="ignore", invalid="ignore"):
        ndvi = (nn - rr) / (nn + rr)
    valido = (r_dn > 0) & (n_dn > 0) & np.isfinite(ndvi) & ((nn + rr) > 0)
    nuvem_t = 0.0
    if s is not None:
        nuvem = np.isin(s, [3, 8, 9, 10])
        valido &= ~np.isin(s, [0, 1, 3, 8, 9, 10, 11])
        nuvem_t = float(100 * (nuvem & dentro).sum() / max(1, dentro.sum()))
    ndvi = np.clip(ndvi, -1, 1)
    v = ndvi[valido & dentro]
    cobertura = float(100 * v.size / max(1, dentro.sum()))
    est = {k: None for k in ("media", "mediana", "minimo", "maximo", "p10", "p90", "desvio")}
    if v.size:
        est = {"media": float(v.mean()), "mediana": float(np.median(v)), "minimo": float(v.min()), "maximo": float(v.max()),
               "p10": float(np.percentile(v, 10)), "p90": float(np.percentile(v, 90)), "desvio": float(v.std())}
    g = np.full((h, w), 255, dtype=np.uint8)
    q = np.clip(np.round((ndvi + 1) * 127), 0, 254).astype(np.uint8)
    g[valido] = q[valido]
    p = item.get("properties", {})
    with _cursor_monit() as cur:
        cur.execute("""INSERT INTO ndvi_imagens (talhao_id, data, cena_id, satelite, nuvem_cena, nuvem_talhao, cobertura,
                         media, mediana, minimo, maximo, p10, p90, desvio, largura, altura, bbox, grade)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                       ON CONFLICT (talhao_id, cena_id) DO UPDATE SET nuvem_talhao = EXCLUDED.nuvem_talhao, cobertura = EXCLUDED.cobertura,
                         media = EXCLUDED.media, mediana = EXCLUDED.mediana, minimo = EXCLUDED.minimo, maximo = EXCLUDED.maximo,
                         p10 = EXCLUDED.p10, p90 = EXCLUDED.p90, desvio = EXCLUDED.desvio, largura = EXCLUDED.largura,
                         altura = EXCLUDED.altura, bbox = EXCLUDED.bbox, grade = EXCLUDED.grade
                       RETURNING id;""",
                    (talhao_id, str(p.get("datetime", ""))[:10], cena_id, p.get("platform", ""), p.get("eo:cloud_cover"), nuvem_t, cobertura,
                     est["media"], est["mediana"], est["minimo"], est["maximo"], est["p10"], est["p90"], est["desvio"], w, h, Json(bounds), _b64_grade(g)))
        nid = cur.fetchone()["id"]
    return {"id": str(nid), "data": str(p.get("datetime", ""))[:10], "cobertura": round(cobertura, 1), "nuvem_talhao": round(nuvem_t, 1), **est}


# ============================================================
# Monitoramento › Análise foliar (tecido vegetal)
# Laudo em PDF (leitor do modelo Laborsolo + leitura genérica por rótulos), planilha (CSV/XLSX) ou digitação.
# Tabela: migracoes/010_analise_foliar.sql
# ============================================================
FOL_ELEMENTOS = [  # chave, nome, unidade, grupo
    ("N", "Nitrogênio", "g/kg", "macro"), ("P", "Fósforo", "g/kg", "macro"), ("K", "Potássio", "g/kg", "macro"),
    ("Ca", "Cálcio", "g/kg", "macro"), ("Mg", "Magnésio", "g/kg", "macro"), ("S", "Enxofre", "g/kg", "macro"),
    ("B", "Boro", "mg/kg", "micro"), ("Cu", "Cobre", "mg/kg", "micro"), ("Fe", "Ferro", "mg/kg", "micro"),
    ("Mn", "Manganês", "mg/kg", "micro"), ("Zn", "Zinco", "mg/kg", "micro"), ("Mo", "Molibdênio", "mg/kg", "micro"),
    ("Ni", "Níquel", "mg/kg", "especial"), ("NO3", "Nitrato", "mg/kg", "especial"), ("Cl", "Cloro", "mg/kg", "especial"),
    ("Al", "Alumínio", "mg/kg", "benefico"), ("Co", "Cobalto", "mg/kg", "benefico"), ("Se", "Selênio", "mg/kg", "benefico"),
    ("Si", "Silício", "mg/kg", "benefico"), ("Na", "Sódio", "mg/kg", "benefico"), ("V", "Vanádio", "mg/kg", "benefico"),
    ("Cd", "Cádmio", "mg/kg", "contaminante"), ("Pb", "Chumbo", "mg/kg", "contaminante"), ("Cr", "Cromo", "mg/kg", "contaminante"),
]
FOL_CHAVES = [e[0] for e in FOL_ELEMENTOS]
FOL_DRIS = ["N", "P", "K", "Ca", "Mg", "S", "B", "Cu", "Fe", "Mn", "Zn"]
FOL_CAB = ["solicitante", "proprietario", "propriedade", "talhao", "municipio", "data_plantio", "data_coleta", "cultura",
           "variedade", "id_amostra", "data_entrada", "data_saida", "idade", "estadio", "cod_lab", "laboratorio"]


def _fol_num(t):
    """'1.490,89' -> 1490.89 ; '0,5' -> 0.5 ; 'N.D.' -> 'nd' ; '***' -> None"""
    if t is None:
        return None
    if isinstance(t, (int, float)):
        return float(t) if math.isfinite(t) else None
    s = str(t).strip()
    if not s or s.lower() in ("nan", "none", "inf", "-inf") or set(s) <= set("*- "):
        return None
    if s.upper().replace(" ", "") in ("N.D.", "ND", "N.D", "<LQ", "NÃODETECTADO"):
        return "nd"
    s = s.replace(" ", "")
    if s.startswith("<"):
        return "nd"
    if "," in s:
        s = s.replace(".", "").replace(",", ".")
    try:
        v = float(s)
        return v if math.isfinite(v) else None
    except ValueError:
        return None


def _fol_palavras_pdf(dados):
    """Palavras de cada página com posição normalizada (x0, y, x1, texto). Lê também texto dentro de figuras."""
    from pdfminer.high_level import extract_pages
    from pdfminer.layout import LTChar
    paginas = []
    for pg in extract_pages(io.BytesIO(dados)):
        W, H, chars = pg.width, pg.height, []
        def walk(o):
            if isinstance(o, LTChar):
                chars.append((o.x0 / W, 1 - o.y1 / H, o.x1 / W, o.get_text())); return
            try:
                for c in o:
                    walk(c)
            except TypeError:
                pass
        walk(pg)
        chars.sort(key=lambda c: (c[1], c[0]))
        linhas = []
        for c in chars:
            if linhas and abs(linhas[-1][0] - c[1]) < 0.004:
                linhas[-1][1].append(c)
            else:
                linhas.append([c[1], [c]])
        pal = []
        for y, cs in linhas:
            cs.sort(key=lambda c: c[0]); w = None
            for c in cs:
                if not c[3].strip():
                    if w: pal.append(w); w = None
                    continue
                if w and c[0] - w[2] < 0.006:
                    w = [w[0], w[1], c[2], w[3] + c[3]]
                else:
                    if w: pal.append(w)
                    w = [c[0], y, c[2], c[3]]
            if w: pal.append(w)
        paginas.append(pal)
    return paginas


def _fol_frases(pal, gap=0.02):
    """Junta palavras vizinhas na mesma linha em frases (x0, y, x1, texto)."""
    pal = sorted(pal, key=lambda w: (round(w[1], 3), w[0])); out = []
    for w in pal:
        if out and abs(out[-1][1] - w[1]) < 0.004 and w[0] - out[-1][2] < gap:
            out[-1] = [out[-1][0], out[-1][1], w[2], out[-1][3] + " " + w[3]]
        else:
            out.append(list(w))
    return out


def _fol_laborsolo(pal):
    """Modelo 'Relatório de ensaio agronômico: tecido vegetal' da Laborsolo (rótulos são desenho; lê pela posição)."""
    fr = _fol_frases(pal)
    def em(x0, x1, y0, y1, frases=fr):
        return sorted([f for f in frases if x0 <= f[0] < x1 and y0 <= f[1] < y1], key=lambda f: (f[1], f[0]))
    # cabeçalho: 5 linhas, 3 colunas
    ys = sorted({round(f[1], 3) for f in fr if f[1] < 0.22 and f[1] > 0.06})
    linhas_cab = []
    for y in ys:
        if not linhas_cab or y - linhas_cab[-1] > 0.012: linhas_cab.append(y)
    cab = {}
    nomes = [("solicitante", "data_plantio", "data_entrada"), ("proprietario", "data_coleta", "data_saida"),
             ("propriedade", "cultura", "idade"), ("talhao", "variedade", "estadio"), ("municipio", "id_amostra", "cod_lab")]
    for i, y in enumerate(linhas_cab[:5]):
        cols = [(0.0, 0.45), (0.45, 0.80), (0.80, 1.0)] if i != 4 else [(0.0, 0.45), (0.45, 0.80), (0.80, 1.0)]
        for (a, b), nome in zip(cols, nomes[i]):
            t = " ".join(f[3] for f in em(a, b, y - 0.006, y + 0.006)).strip()
            if t and not set(t) <= set("*- "):
                cab[nome] = t
    for k in ("data_plantio", "data_coleta", "data_entrada", "data_saida"):
        if k in cab:
            import re as _r
            m = _r.search(r"(\d{2})/(\d{2})/(\d{4})", cab[k]); cab[k] = f"{m.group(3)}-{m.group(2)}-{m.group(1)}" if m else None
    cab = {k: v for k, v in cab.items() if v}
    cab["laboratorio"] = "Laborsolo"
    # resultados: valores numéricos nas colunas, de cima para baixo
    numeros = [f for f in fr if _fol_num(f[3]) is not None or f[3].replace(" ", "") in ("***", "*-*")]
    def coluna(x0, x1, y0, y1):
        return [_fol_num(f[3]) for f in em(x0, x1, y0, y1, numeros)]
    def refs(x0, x1, y0, y1):
        out = []
        for f in em(x0, x1, y0, y1):
            t = f[3].replace(" ", "")
            if "-" in t:
                a, b = t.split("-", 1); a, b = _fol_num(a), _fol_num(b)
                if isinstance(a, float) and isinstance(b, float): out.append([a, b])
        return out
    res = {}
    mac, mic = coluna(0.0, 0.16, 0.23, 0.42), coluna(0.34, 0.47, 0.23, 0.42)
    rmac, rmic = refs(0.25, 0.35, 0.23, 0.42), refs(0.56, 0.67, 0.23, 0.42)
    if len(mac) != 6 or len(mic) != 6:
        return None
    for ks, vs, rs in ((FOL_CHAVES[:6], mac, rmac), (FOL_CHAVES[6:12], mic, rmic)):
        for i, k in enumerate(ks):
            res[k] = {"v": vs[i] if isinstance(vs[i], float) else None, "nd": vs[i] == "nd"}
            if len(rs) == 6: res[k]["ref"] = rs[i]
    # especiais / benéficos / contaminantes: 3 colunas, linhas por faixa de altura
    grade = [(0.23, 0.29, ["Ni", "NO3", "Cl"]), (0.295, 0.325, ["Al", "Co", "Se"]), (0.325, 0.355, ["Si", "Na", "V"]), (0.375, 0.42, ["Cd", "Pb", "Cr"])]
    for y0, y1, ks in grade:
        for (x0, x1), k in zip([(0.66, 0.77), (0.77, 0.87), (0.87, 1.0)], ks):
            v = coluna(x0, x1, y0, y1)
            if v and v[0] is not None:
                res[k] = {"v": v[0] if isinstance(v[0], float) else None, "nd": v[0] == "nd"}
    # DRIS: coluna de índices (11 nutrientes) e IMS
    dv = [v for v in coluna(0.38, 0.47, 0.47, 0.80) if isinstance(v, float)]
    dris = dict(zip(FOL_DRIS, dv)) if len(dv) == 11 else {}
    ims = coluna(0.38, 0.47, 0.82, 0.87)
    ibn = coluna(0.62, 0.75, 0.49, 0.53)
    ibnm = coluna(0.55, 0.64, 0.55, 0.58)
    out = {"cabecalho": cab, "resultados": res, "dris": dris,
           "ims": ims[0] if ims and isinstance(ims[0], float) else None,
           "ibn": ibn[0] if ibn and isinstance(ibn[0], float) else None,
           "ibn_medio": ibnm[0] if ibnm and isinstance(ibnm[0], float) else None}
    return out


_FOL_ALIAS = {
    "N": ["nitrogenio", "n total", "n", "nitrogenio total"], "P": ["fosforo", "p"], "K": ["potassio", "k"], "Ca": ["calcio", "ca"],
    "Mg": ["magnesio", "mg"], "S": ["enxofre", "s"], "B": ["boro", "b"], "Cu": ["cobre", "cu"], "Fe": ["ferro", "fe"],
    "Mn": ["manganes", "mn"], "Zn": ["zinco", "zn"], "Mo": ["molibdenio", "mo"], "Ni": ["niquel", "ni"], "NO3": ["nitrato", "no3"],
    "Cl": ["cloro", "cl"], "Al": ["aluminio", "al"], "Co": ["cobalto", "co"], "Se": ["selenio", "se"], "Si": ["silicio", "si"],
    "Na": ["sodio", "na"], "V": ["vanadio", "v"], "Cd": ["cadmio", "cd"], "Pb": ["chumbo", "pb"], "Cr": ["cromo", "cr"],
}


def _fol_norm(t):
    import unicodedata
    t = unicodedata.normalize("NFKD", str(t)).encode("ascii", "ignore").decode().lower()
    return " ".join(re.sub(r"[^a-z0-9]+", " ", t).split())


def _fol_chave(nome):
    """Elemento a partir do nome da coluna/rótulo ('Fósforo (g/kg)', 'P', 'Zn mg/kg' ...)."""
    n = _fol_norm(nome)
    for k, al in _FOL_ALIAS.items():          # nome exato antes de tirar unidades ('Mg' é magnésio, não miligrama)
        if n in al:
            return k
    tk = n.split(" ")
    unid = {"g", "kg", "mg", "dag", "ppm", "ms", "m", "s", "total", "teor", "foliar", "resultado"}
    if len(tk) > 1 and all(x in unid for x in tk[1:]):          # 'Mg (g/kg)', 'Zn mg/kg', 'P %'
        for k, al in _FOL_ALIAS.items():
            if tk[0] in al:
                return k
    n = re.sub(r"\s*\b(g kg|mg kg|g|mg|dag|dag kg|ppm|kg|ms|m s|total|teor|foliar|resultado)\b", " ", " " + n)
    n = " ".join(n.split())
    if n.split(" ")[0] in ("mg",) and len(n.split(" ")) == 1:
        return "Mg"
    n = " ".join(n.split())
    for k, al in _FOL_ALIAS.items():
        if n in al:
            return k
    for k, al in _FOL_ALIAS.items():
        for a in al:
            if len(a) > 3 and n.startswith(a):
                return k
    return None


def _fol_generico(pal):
    """PDF com rótulos em texto: 'Nitrogênio ... 35,77 ... 27 - 35'. Pega o 1º número depois do rótulo na mesma linha."""
    fr = _fol_frases(pal, gap=0.012); res = {}
    linhas = {}
    for f in fr:
        linhas.setdefault(round(f[1] / 0.006), []).append(f)
    for _, fs in sorted(linhas.items()):
        fs.sort(key=lambda f: f[0])
        for i, f in enumerate(fs):
            k = _fol_chave(f[3])
            if not k or k in res or len(f[3]) > 30:
                continue
            for g in fs[i + 1:i + 4]:
                v = _fol_num(g[3])
                if v is not None:
                    res[k] = {"v": v if isinstance(v, float) else None, "nd": v == "nd"}
                    break
    if sum(1 for k in FOL_CHAVES[:12] if k in res) < 4:
        return None
    return {"cabecalho": {}, "resultados": res, "dris": {}, "ims": None, "ibn": None, "ibn_medio": None}


def fol_ler_pdf(dados):
    try:
        paginas = _fol_palavras_pdf(dados)
    except Exception as e:
        raise HTTPException(422, f"Não consegui ler o PDF ({type(e).__name__}).")
    if not any(paginas):
        raise HTTPException(422, "O PDF não tem texto (parece digitalizado/escaneado). Peça ao laboratório o PDF original ou use a planilha.")
    texto = " ".join(w[3] for p in paginas for w in p).lower()
    amostras, modelo = [], None
    for pal in paginas:
        if not pal:
            continue
        a = _fol_laborsolo(pal) if ("laborsolo" in texto or "tecido" in texto) else None
        if a:
            modelo = "Laborsolo — tecido vegetal"
        else:
            a = _fol_generico(pal)
            if a: modelo = modelo or "leitura genérica por rótulos"
        if a:
            amostras.append(a)
    if not amostras:
        raise HTTPException(422, "Não reconheci o formato deste laudo em PDF. Use a planilha (modelo disponível na tela) ou digite os resultados.")
    return {"modelo": modelo, "amostras": amostras}


def fol_ler_planilha(dados, nome):
    """Uma linha por amostra. Colunas reconhecidas pelo nome do elemento (N, Fósforo, Zn mg/kg...), DRIS ('DRIS N',
    'Índice N'), IBN, IMS e cabeçalho (amostra, data de coleta, cultura, variedade, estádio, laboratório)."""
    ext = nome.lower().rsplit(".", 1)[-1]
    try:
        if ext in ("xlsx", "xls", "xlsm"):
            bruto = pd.read_excel(io.BytesIO(dados), header=None, dtype=str)
        else:
            txt = dados.decode("utf-8-sig", errors="replace")
            sep = ";" if txt.count(";") >= txt.count(",") else ","
            bruto = pd.read_csv(io.StringIO(txt), header=None, dtype=str, sep=sep)
    except Exception as e:
        raise HTTPException(422, f"Não consegui ler a planilha ({type(e).__name__}).")
    lin_cab = None
    for i in range(min(25, len(bruto))):
        if sum(1 for v in bruto.iloc[i].tolist() if isinstance(v, str) and _fol_chave(v)) >= 3:
            lin_cab = i; break
    if lin_cab is None:
        raise HTTPException(422, "Não encontrei as colunas dos nutrientes (N, P, K, Ca, Mg...). Use o modelo de planilha.")
    cols = [str(c) if isinstance(c, str) else "" for c in bruto.iloc[lin_cab].tolist()]
    mapa, dris_c, extra, gkg = {}, {}, {}, set()
    cab_alias = {"id_amostra": ["amostra", "id amostra", "identificacao", "ponto", "talhao", "codigo"], "data_coleta": ["data coleta", "data de coleta", "coleta", "data"],
                 "cultura": ["cultura"], "variedade": ["variedade", "cultivar", "hibrido"], "estadio": ["estadio", "estadio fenologico", "fase"],
                 "laboratorio": ["laboratorio", "lab"], "cod_lab": ["cod lab", "codigo lab", "n lab", "numero lab"]}
    pct = set()
    for j, c in enumerate(cols):
        n = _fol_norm(c)
        if not n:
            continue
        if n.startswith("dris") or n.startswith("indice ") or n.startswith("i dris"):
            k = _fol_chave(re.sub(r"^(dris|indice|i dris)\s*", "", n))
            if k: dris_c[k] = j
            continue
        if n in ("ibn", "indice de balanco nutricional"): extra["ibn"] = j; continue
        if n in ("ibn medio", "ibnm"): extra["ibn_medio"] = j; continue
        if n in ("ims", "indice de materia seca"): extra["ims"] = j; continue
        hit = next((k for k, al in cab_alias.items() if n in al), None)
        if hit:
            extra.setdefault(hit, j); continue
        k = _fol_chave(c)
        if k and k not in mapa:
            mapa[k] = j
            if re.search(r"%|dag", c.lower()): pct.add(k)
            elif re.search(r"g\s*/\s*kg|g kg", c.lower()): gkg.add(k)
    avisos = []
    if pct:   # macronutrientes sem unidade numa planilha que traz outros em %: também em %
        sem = [k for k in mapa if k in FOL_CHAVES[:6] and k not in pct and k not in gkg]
        if sem:
            pct.update(sem); avisos.append(f"{', '.join(sem)} sem unidade: considerados em % como os demais macronutrientes (convertidos para g/kg).")
    amostras = []
    for i in range(lin_cab + 1, len(bruto)):
        row = bruto.iloc[i].tolist()
        res = {}
        for k, j in mapa.items():
            v = _fol_num(row[j]) if j < len(row) else None
            if v is None:
                continue
            if isinstance(v, float) and k in pct: v *= 10.0       # % (dag/kg) -> g/kg
            res[k] = {"v": v if isinstance(v, float) else None, "nd": v == "nd"}
        if sum(1 for k in res if res[k]["v"] is not None) < 2:
            continue
        cab = {}
        for k in ("id_amostra", "cultura", "variedade", "estadio", "laboratorio", "cod_lab", "data_coleta"):
            if k in extra and extra[k] < len(row) and isinstance(row[extra[k]], str) and row[extra[k]].strip():
                cab[k] = row[extra[k]].strip()
        if "data_coleta" in cab:
            d = pd.to_datetime(cab["data_coleta"], dayfirst=True, errors="coerce")
            cab["data_coleta"] = d.date().isoformat() if not pd.isna(d) else None
        dris = {k: _fol_num(row[j]) for k, j in dris_c.items() if j < len(row) and isinstance(_fol_num(row[j]), float)}
        g = lambda k: (_fol_num(row[extra[k]]) if k in extra and extra[k] < len(row) else None)
        amostras.append({"cabecalho": {k: v for k, v in cab.items() if v}, "resultados": res, "dris": dris,
                         "ims": g("ims") if isinstance(g("ims"), float) else None, "ibn": g("ibn") if isinstance(g("ibn"), float) else None,
                         "ibn_medio": g("ibn_medio") if isinstance(g("ibn_medio"), float) else None})
    if not amostras:
        raise HTTPException(422, "A planilha não tem linhas com resultados.")
    # macronutrientes em % sem indicação: N foliar em g/kg fica tipicamente entre 10 e 60
    ns = [a["resultados"]["N"]["v"] for a in amostras if a["resultados"].get("N", {}).get("v")]
    if ns and "N" not in pct and sorted(ns)[len(ns) // 2] < 8:
        for a in amostras:
            for k in FOL_CHAVES[:6]:
                if a["resultados"].get(k, {}).get("v") is not None: a["resultados"][k]["v"] *= 10.0
        avisos.append("Os macronutrientes pareciam estar em % (dag/kg) e foram convertidos para g/kg (× 10). Confira.")
    return {"modelo": "planilha", "amostras": amostras, "avisos": avisos}


FOL_DICA_SQL = "A tabela de análise foliar ainda não existe no banco. Rode no SQL Editor do Supabase o conteúdo de migracoes/010_analise_foliar.sql."


@contextmanager
def _cursor_foliar():
    try:
        with get_cursor() as cur:
            yield cur
    except psycopg2.errors.UndefinedTable:
        raise HTTPException(409, FOL_DICA_SQL)


def _fol_limpar(a):
    """Só elementos conhecidos e números válidos."""
    def f(x):
        try:
            x = float(x); return x if math.isfinite(x) else None
        except (TypeError, ValueError):
            return None
    res = {}
    for k, v in ((a or {}).get("resultados") or {}).items():
        if k not in FOL_CHAVES or not isinstance(v, dict):
            continue
        item = {"v": f(v.get("v")), "nd": bool(v.get("nd"))}
        r = v.get("ref")
        if isinstance(r, (list, tuple)) and len(r) == 2 and f(r[0]) is not None and f(r[1]) is not None and f(r[1]) >= f(r[0]):
            item["ref"] = [f(r[0]), f(r[1])]
        if item["v"] is not None or item["nd"]:
            res[k] = item
    dris = {k: f(v) for k, v in ((a or {}).get("dris") or {}).items() if k in FOL_DRIS and f(v) is not None}
    cab = {k: str(v)[:200] for k, v in ((a or {}).get("cabecalho") or {}).items() if k in FOL_CAB and v not in (None, "")}
    return res, dris, cab, f((a or {}).get("ims")), f((a or {}).get("ibn")), f((a or {}).get("ibn_medio"))


def _fol_data(t):
    try:
        return _date.fromisoformat(str(t)[:10]) if t else None
    except ValueError:
        return None


@app.post("/talhoes/{talhao_id}/foliar/ler")
async def foliar_ler(talhao_id: str, arquivo: UploadFile = File(...), usuario_id: str = Depends(get_usuario_atual)):
    """Lê o laudo (PDF ou planilha) e devolve as amostras para conferir na tela — não grava nada."""
    _uuid_valido(talhao_id)
    with get_cursor() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
    dados = await arquivo.read()
    if len(dados) > 25 * 1024 * 1024:
        raise HTTPException(413, "Arquivo maior que 25 MB.")
    nome = arquivo.filename or "laudo"
    if nome.lower().endswith(".pdf") or dados[:4] == b"%PDF":
        r = fol_ler_pdf(dados)
    elif nome.lower().rsplit(".", 1)[-1] in ("xlsx", "xls", "xlsm", "csv", "txt"):
        r = fol_ler_planilha(dados, nome)
    else:
        raise HTTPException(400, "Envie o laudo em PDF ou a planilha (XLSX ou CSV).")
    r["arquivo"] = nome
    return r


class FoliarBody(BaseModel):
    cad_safra_id: str | None = None
    safra_id: str | None = None
    origem: str | None = None
    arquivo: str | None = None
    observacoes: str | None = None
    data_coleta: str | None = None
    cultura: str | None = None
    estadio: str | None = None
    amostra: dict | None = None
    amostras: list[dict] | None = None


def _fol_safra(cur, talhao_id, usuario_id, body):
    from types import SimpleNamespace
    return _resolver_safra_operacao(cur, talhao_id, usuario_id, SimpleNamespace(cad_safra_id=body.cad_safra_id, safra_id=body.safra_id, tipo="foliar", dados={}))


FOL_CAMPOS = "id, talhao_id, safra_id, (SELECT nome FROM safras s WHERE s.id = a.safra_id) AS safra_nome, data_coleta, cultura, estadio, laboratorio, cod_lab, cabecalho, resultados, dris, ims, ibn, ibn_medio, origem, arquivo, observacoes, criado_em, atualizado_em"


@app.get("/talhoes/{talhao_id}/foliar")
def foliar_listar(talhao_id: str, usuario_id: str = Depends(get_usuario_atual)):
    _uuid_valido(talhao_id)
    with _cursor_foliar() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        cur.execute(f"SELECT {FOL_CAMPOS} FROM analises_foliares a WHERE talhao_id = %s ORDER BY coalesce(data_coleta, criado_em::date) DESC, criado_em DESC;", (talhao_id,))
        return cur.fetchall()


@app.post("/talhoes/{talhao_id}/foliar")
def foliar_salvar(talhao_id: str, body: FoliarBody, usuario_id: str = Depends(get_usuario_atual)):
    """Grava uma ou mais amostras (cada uma vira uma análise)."""
    _uuid_valido(talhao_id)
    lista = body.amostras or ([body.amostra] if body.amostra else [])
    if not lista:
        raise HTTPException(400, "Nenhuma amostra para gravar.")
    ids = []
    with _cursor_foliar() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        sid = _fol_safra(cur, talhao_id, usuario_id, body)
        for a in lista[:200]:
            res, dris, cab, ims, ibn, ibnm = _fol_limpar(a)
            if not res:
                continue
            cur.execute("""INSERT INTO analises_foliares (talhao_id, safra_id, data_coleta, cultura, estadio, laboratorio, cod_lab, cabecalho, resultados,
                             dris, ims, ibn, ibn_medio, origem, arquivo, observacoes) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id;""",
                        (talhao_id, sid, _fol_data(a.get("data_coleta") or cab.get("data_coleta") or body.data_coleta),
                         str(a.get("cultura") or body.cultura or cab.get("cultura") or "")[:120], str(a.get("estadio") or body.estadio or cab.get("estadio") or "")[:120],
                         cab.get("laboratorio", "")[:120], cab.get("cod_lab", "")[:120], Json(cab), Json(res), Json(dris), ims, ibn, ibnm,
                         (body.origem or "manual")[:20], (body.arquivo or "")[:200], str(a.get("observacoes") or body.observacoes or "")[:2000]))
            ids.append(str(cur.fetchone()["id"]))
    if not ids:
        raise HTTPException(400, "As amostras não têm resultados.")
    return {"ids": ids}


def _dono_foliar(cur, fid, usuario_id):
    cur.execute("SELECT talhao_id FROM analises_foliares WHERE id = %s;", (fid,))
    r = cur.fetchone()
    return r["talhao_id"] if r and _dono_talhao(cur, r["talhao_id"], usuario_id) else None


@app.put("/foliar/{fid}")
def foliar_editar(fid: str, body: FoliarBody, usuario_id: str = Depends(get_usuario_atual)):
    _uuid_valido(fid)
    with _cursor_foliar() as cur:
        tid = _dono_foliar(cur, fid, usuario_id)
        if not tid:
            raise HTTPException(404, "Análise não encontrada.")
        a = body.amostra or {}
        res, dris, cab, ims, ibn, ibnm = _fol_limpar(a)
        if not res:
            raise HTTPException(400, "Informe ao menos um resultado.")
        sid = _fol_safra(cur, tid, usuario_id, body)
        cur.execute("""UPDATE analises_foliares SET safra_id = %s, data_coleta = %s, cultura = %s, estadio = %s, laboratorio = %s, cod_lab = %s, cabecalho = %s,
                         resultados = %s, dris = %s, ims = %s, ibn = %s, ibn_medio = %s, observacoes = %s, atualizado_em = now() WHERE id = %s;""",
                    (sid, _fol_data(a.get("data_coleta") or body.data_coleta), str(a.get("cultura") or body.cultura or "")[:120], str(a.get("estadio") or body.estadio or "")[:120],
                     cab.get("laboratorio", "")[:120], cab.get("cod_lab", "")[:120], Json(cab), Json(res), Json(dris), ims, ibn, ibnm,
                     str(a.get("observacoes") or body.observacoes or "")[:2000], fid))
    return {"salvo": True}


@app.delete("/foliar/{fid}")
def foliar_excluir(fid: str, usuario_id: str = Depends(get_usuario_atual)):
    _uuid_valido(fid)
    with _cursor_foliar() as cur:
        if not _dono_foliar(cur, fid, usuario_id):
            raise HTTPException(404, "Análise não encontrada.")
        cur.execute("DELETE FROM analises_foliares WHERE id = %s;", (fid,))
    return {"excluido": True}


# ============================================================
# Configurações: equações de cálculo (calagem, diagnóstico de P e K) — uma por usuário
# Tabela: migracoes/011_config_equacoes.sql. As equações são avaliadas no app (expressões simples).
# ============================================================
CFG_DICA_SQL = "A tabela de configurações ainda não existe no banco. Rode no SQL Editor do Supabase o conteúdo de migracoes/011_config_equacoes.sql."


@app.get("/config/equacoes")
def config_equacoes_obter(usuario_id: str = Depends(get_usuario_atual)):
    try:
        with get_cursor() as cur:
            cur.execute("SELECT equacoes, atualizado_em FROM config_usuario WHERE usuario_id = %s;", (usuario_id,))
            r = cur.fetchone()
    except psycopg2.errors.UndefinedTable:
        raise HTTPException(409, CFG_DICA_SQL)
    return {"equacoes": (r or {}).get("equacoes") or {}, "atualizado_em": (r or {}).get("atualizado_em")}


class EquacoesBody(BaseModel):
    equacoes: dict


@app.put("/config/equacoes")
def config_equacoes_salvar(body: EquacoesBody, usuario_id: str = Depends(get_usuario_atual)):
    texto = _json_mod.dumps(body.equacoes)
    if len(texto) > 60000:
        raise HTTPException(413, "Configuração grande demais.")
    try:
        with get_cursor() as cur:
            cur.execute("""INSERT INTO config_usuario (usuario_id, equacoes, atualizado_em) VALUES (%s, %s, now())
                           ON CONFLICT (usuario_id) DO UPDATE SET equacoes = EXCLUDED.equacoes, atualizado_em = now();""",
                        (usuario_id, Json(body.equacoes)))
    except psycopg2.errors.UndefinedTable:
        raise HTTPException(409, CFG_DICA_SQL)
    return {"salvo": True}


# ---- Processamento em lote, em segundo plano ----
# O processamento de uma cena pode passar de 1 minuto numa instância pequena, e o proxy do Render corta
# requisições longas (o navegador só vê "Failed to fetch"). Por isso o app cria uma tarefa e consulta o andamento.
import threading as _threading
from concurrent.futures import ThreadPoolExecutor as _TPE
_NDVI_EXEC = _TPE(max_workers=1)          # uma cena por vez: menos memória
_NDVI_TAREFAS, _NDVI_LOCK = {}, _threading.Lock()


class NdviLoteBody(BaseModel):
    cenas: list[str]


def _ndvi_rodar_lote(tid, talhao_id, geom, cenas):
    t = _NDVI_TAREFAS[tid]
    for i, cid in enumerate(cenas):
        with _NDVI_LOCK:
            t.update(atual=cid, indice=i + 1)
        try:
            r = _ndvi_processar_cena(talhao_id, cid, geom)
            with _NDVI_LOCK:
                t["feitas"].append({"cena_id": cid, **r})
        except HTTPException as e:
            with _NDVI_LOCK:
                t["erros"].append({"cena_id": cid, "erro": str(e.detail)})
        except Exception as e:
            import traceback, logging
            logging.getLogger("terranexo").error("NDVI %s: %s", cid, traceback.format_exc())
            with _NDVI_LOCK:
                t["erros"].append({"cena_id": cid, "erro": f"Falha ao processar a cena ({type(e).__name__}: {str(e)[:160]})"})
    with _NDVI_LOCK:
        t.update(status="concluida", atual=None, fim=time.time())


@app.post("/talhoes/{talhao_id}/ndvi/lote")
def ndvi_lote(talhao_id: str, body: NdviLoteBody, usuario_id: str = Depends(get_usuario_atual)):
    _uuid_valido(talhao_id)
    cenas = [c for c in dict.fromkeys(body.cenas or []) if _re.fullmatch(r"[A-Za-z0-9_.\-]{5,120}", c)][:40]
    if not cenas:
        raise HTTPException(400, "Selecione ao menos uma cena.")
    with _cursor_monit() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        geom = _geom_talhao(cur, talhao_id)
    agora = time.time()
    with _NDVI_LOCK:
        for k in [k for k, v in _NDVI_TAREFAS.items() if v.get("fim") and agora - v["fim"] > 3600]:
            del _NDVI_TAREFAS[k]
        tid = str(_uuid_mod.uuid4())
        _NDVI_TAREFAS[tid] = {"id": tid, "usuario_id": usuario_id, "talhao_id": talhao_id, "status": "rodando", "total": len(cenas),
                              "indice": 0, "atual": None, "feitas": [], "erros": [], "inicio": agora, "fim": None}
    _NDVI_EXEC.submit(_ndvi_rodar_lote, tid, talhao_id, geom, cenas)
    return {"tarefa": tid, "total": len(cenas)}


@app.get("/ndvi/tarefas/{tid}")
def ndvi_tarefa(tid: str, usuario_id: str = Depends(get_usuario_atual)):
    with _NDVI_LOCK:
        t = _NDVI_TAREFAS.get(tid)
        if not t or t["usuario_id"] != usuario_id:
            raise HTTPException(404, "Tarefa não encontrada — o servidor pode ter reiniciado durante o processamento.")
        return {k: v for k, v in t.items() if k != "usuario_id"} | {"feitas": list(t["feitas"]), "erros": list(t["erros"])}


NDVI_LISTA = "id, talhao_id, data, cena_id, satelite, nuvem_cena, nuvem_talhao, cobertura, media, mediana, minimo, maximo, p10, p90, desvio, largura, altura, bbox"


@app.get("/talhoes/{talhao_id}/ndvi")
def ndvi_listar(talhao_id: str, usuario_id: str = Depends(get_usuario_atual)):
    _uuid_valido(talhao_id)
    with _cursor_monit() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        cur.execute(f"SELECT {NDVI_LISTA} FROM ndvi_imagens WHERE talhao_id = %s ORDER BY data;", (talhao_id,))
        return cur.fetchall()


@app.get("/ndvi/{nid}")
def ndvi_obter(nid: str, usuario_id: str = Depends(get_usuario_atual)):
    _uuid_valido(nid)
    with _cursor_monit() as cur:
        cur.execute(f"SELECT {NDVI_LISTA}, grade FROM ndvi_imagens WHERE id = %s;", (nid,))
        r = cur.fetchone()
        if not r or not _dono_talhao(cur, r["talhao_id"], usuario_id):
            raise HTTPException(404, "Imagem não encontrada.")
        return r


@app.delete("/ndvi/{nid}")
def ndvi_excluir(nid: str, usuario_id: str = Depends(get_usuario_atual)):
    _uuid_valido(nid)
    with _cursor_monit() as cur:
        cur.execute("SELECT talhao_id FROM ndvi_imagens WHERE id = %s;", (nid,))
        r = cur.fetchone()
        if not r or not _dono_talhao(cur, r["talhao_id"], usuario_id):
            raise HTTPException(404, "Imagem não encontrada.")
        cur.execute("DELETE FROM ndvi_imagens WHERE id = %s;", (nid,))
    return {"ok": True}


# ---------- Mapas de colheita ----------
COL_RE_SECO = _re.compile(r"(dry|seco|seca|drymass|vryieldmas|yld_?mass_?d|massa_?seca)", _re.I)
COL_RE_PROD = _re.compile(r"(yld|yield|rendim|produt|prod_|^prod$|kg_?ha|t_?ha|bu_?ac|sc_?ha|massa)", _re.I)
COL_RE_NAO = _re.compile(r"(vol|flow|fluxo|umid|moist|hum|area|dist|width|larg|speed|vel|elev|alt|time|tempo|head|pass|swath|cycle|^id$|^fid$|lat|lon|^x$|^y$|ponto|point|sect|track|duration|date|data)", _re.I)
COL_RE_UMID = _re.compile(r"(moist|umid|humid|^hum|h2o)", _re.I)
COL_RE_VEL = _re.compile(r"(speed|veloc|^vel)", _re.I)
COL_UNIDADES = {"kg/ha": 1.0, "t/ha": 1000.0, "sc/ha": 60.0, "bu/ac": None, "lb/ac": 1.12085}
COL_BU_KG = {"soja": 27.2155, "milho": 25.4012, "trigo": 27.2155, "sorgo": 25.4012, "cevada": 21.7724, "aveia": 14.515, "arroz": 20.4117, "canola": 22.6796, "feijao": 27.2155}


def _num(v):
    if v is None:
        return np.nan
    if isinstance(v, (int, float)):
        return float(v)
    s = str(v).strip().replace(" ", "")
    if not s:
        return np.nan
    if "," in s and "." in s:
        s = s.replace(".", "").replace(",", ".") if s.rfind(",") > s.rfind(".") else s.replace(",", "")
    else:
        s = s.replace(",", ".")
    try:
        return float(s)
    except ValueError:
        return np.nan


def _col_tabela(cab, linhas):
    """Colunas numéricas (>60% numérico) de uma tabela, como arrays float."""
    out = {}
    for j, nome in enumerate(cab):
        vals = np.array([_num(l[j]) if j < len(l) else np.nan for l in linhas], dtype=float)
        if vals.size and np.isfinite(vals).mean() > 0.6:
            out[str(nome).strip() or f"col{j + 1}"] = vals
    return out


def _col_ler_shp(arquivos):
    import shapefile
    shps = [n for n in arquivos if n.lower().endswith(".shp")]
    melhor = None
    for n in shps:
        base = n[:-4]
        pega = lambda ext: next((arquivos[k] for k in arquivos if k.lower() == (base + ext).lower()), None)
        dbf, shx, prj = pega(".dbf"), pega(".shx"), pega(".prj")
        if not dbf:
            continue
        try:
            rd = shapefile.Reader(shp=_io.BytesIO(arquivos[n]), dbf=_io.BytesIO(dbf), shx=_io.BytesIO(shx) if shx else None, encoding="latin-1")
        except Exception:
            continue
        nomes = [f[0] for f in rd.fields[1:]]
        xs, ys, linhas = [], [], []
        for sr in rd.iterShapeRecords():
            pts = sr.shape.points
            if not pts:
                continue
            if len(pts) == 1:
                x, y = pts[0][0], pts[0][1]
            else:
                x, y = float(np.mean([p[0] for p in pts])), float(np.mean([p[1] for p in pts]))
            xs.append(x); ys.append(y); linhas.append(list(sr.record))
        if not xs:
            continue
        cand = (len(xs), nomes, np.array(xs, float), np.array(ys, float), linhas, prj.decode("latin-1", "ignore") if prj else None, n)
        if not melhor or cand[0] > melhor[0]:
            melhor = cand
    if not melhor:
        raise HTTPException(422, "Nenhum shapefile de pontos com tabela de atributos (.shp + .dbf) foi encontrado no arquivo.")
    _, nomes, xs, ys, linhas, prj, nome = melhor
    return xs, ys, _col_tabela(nomes, linhas), prj, nome


def _col_ler_texto(txt):
    linhas = [l for l in txt.splitlines() if l.strip()]
    if len(linhas) < 2:
        raise HTTPException(422, "O arquivo de texto não tem linhas de dados.")
    # separador: o que divide o cabeçalho e as primeiras linhas no mesmo número de colunas (vírgula por último,
    # porque também é o separador decimal brasileiro)
    def consistente(d):
        ns = [len(next(_csv.reader([l], delimiter=d))) for l in linhas[:20]]
        return ns[0] if ns[0] > 1 and all(n == ns[0] for n in ns) else 0
    delim = next((d for d in [";", "\t", "|", ","] if consistente(d)), max([";", "\t", ","], key=lambda d: linhas[0].count(d)))
    rows = list(_csv.reader(linhas, delimiter=delim))
    cab = [c.strip() for c in rows[0]]
    tab = _col_tabela(cab, rows[1:])
    def acha(rx):
        return next((c for c in cab if c in tab and _re.search(rx, c, _re.I)), None)
    cx = acha(r"^(lon|long|longitude|lng)\b") or acha(r"^(x|easting|leste|coord_?x)$") or acha(r"lon")
    cy = acha(r"^(lat|latitude)\b") or acha(r"^(y|northing|norte|coord_?y)$") or acha(r"lat")
    if not cx or not cy:
        raise HTTPException(422, "Não encontrei as colunas de coordenadas (latitude/longitude ou X/Y) no arquivo.")
    xs, ys = tab.pop(cx), tab.pop(cy)
    return xs, ys, tab, None, "texto"


def _col_ler_geojson(txt):
    gj = _json_mod.loads(txt)
    feats = gj.get("features", []) if isinstance(gj, dict) else []
    xs, ys, props = [], [], []
    for f in feats:
        g = f.get("geometry") or {}
        c = g.get("coordinates")
        if g.get("type") == "Point" and c:
            xs.append(c[0]); ys.append(c[1]); props.append(f.get("properties") or {})
    if not xs:
        raise HTTPException(422, "O GeoJSON não tem pontos.")
    nomes = sorted({k for p in props for k in p})
    return np.array(xs, float), np.array(ys, float), _col_tabela(nomes, [[p.get(k) for k in nomes] for p in props]), "EPSG:4326", "geojson"


def _col_ler(nome, bruto):
    nome_l = (nome or "").lower()
    if nome_l.endswith(".zip"):
        try:
            z = _zip.ZipFile(_io.BytesIO(bruto))
        except _zip.BadZipFile:
            raise HTTPException(422, "Arquivo .zip inválido.")
        arq = {i.filename: z.read(i) for i in z.infolist() if not i.is_dir() and i.file_size < 300_000_000}
        if any(k.lower().endswith(".shp") for k in arq):
            return _col_ler_shp(arq)
        for k, v in arq.items():
            if k.lower().endswith((".csv", ".txt")):
                return _col_ler_texto(v.decode("utf-8-sig", "ignore") if b"\xef\xbb\xbf" in v[:3] else v.decode("latin-1"))
            if k.lower().endswith((".geojson", ".json")):
                return _col_ler_geojson(v.decode("utf-8", "ignore"))
        raise HTTPException(422, "O .zip não tem shapefile, CSV/TXT nem GeoJSON.")
    if nome_l.endswith((".geojson", ".json")):
        return _col_ler_geojson(bruto.decode("utf-8", "ignore"))
    if nome_l.endswith((".csv", ".txt")):
        try:
            txt = bruto.decode("utf-8-sig")
        except UnicodeDecodeError:
            txt = bruto.decode("latin-1")
        return _col_ler_texto(txt)
    raise HTTPException(415, "Formato não reconhecido. Envie o shapefile da colheitadeira compactado em .zip (com .shp, .dbf, .shx e .prj), CSV/TXT ou GeoJSON.")


def _col_coords(xs, ys, prj, geom):
    """Converte para lon/lat. Usa o .prj quando existe; senão identifica o sistema pelos pontos que caem no talhão."""
    from pyproj import CRS, Transformer
    if prj:
        try:
            crs = CRS.from_user_input(prj) if prj.startswith("EPSG") else CRS.from_wkt(prj)
            if crs.to_epsg() == 4326 or crs.is_geographic:
                return xs, ys, crs.name
            lon, lat = Transformer.from_crs(crs, 4326, always_xy=True).transform(xs, ys)
            return np.asarray(lon), np.asarray(lat), crs.name
        except Exception:
            pass
    ok = np.isfinite(xs) & np.isfinite(ys)
    idx = np.flatnonzero(ok)
    if not idx.size:
        raise HTTPException(422, "O arquivo não tem coordenadas válidas.")
    amostra = idx[np.linspace(0, idx.size - 1, min(400, idx.size)).astype(int)]
    lon_a, lat_a, info = _converter_para_talhao(xs[amostra], ys[amostra], geom)
    if info.get("epsg") == 4326:
        troca = "latitude, longitude" in info.get("detalhe", "")
        return (ys, xs, info["sistema"]) if troca else (xs, ys, info["sistema"])
    troca = "trocados" in info.get("sistema", "")
    lon, lat = Transformer.from_crs(info["epsg"], 4326, always_xy=True).transform(ys if troca else xs, xs if troca else ys)
    return np.asarray(lon), np.asarray(lat), info["sistema"]


def _col_sugestoes(campos):
    nomes = list(campos)
    secos = [c for c in nomes if COL_RE_SECO.search(c) and COL_RE_PROD.search(c + " yld")]
    prods = [c for c in nomes if COL_RE_PROD.search(c) and not COL_RE_NAO.search(c)]
    prod = (secos or prods or [None])[0]
    if prod is None:   # maior mediana positiva entre colunas que não são claramente outra coisa
        resto = [c for c in nomes if not COL_RE_NAO.search(c)]
        prod = max(resto, key=lambda c: np.nanmedian(campos[c]) if np.isfinite(campos[c]).any() else -1, default=None)
    umid = next((c for c in nomes if COL_RE_UMID.search(c)), None)
    vel = next((c for c in nomes if COL_RE_VEL.search(c)), None)
    return prod, umid, vel


def _col_unidade(nome, valores):
    n = (nome or "").lower()
    if _re.search(r"bu", n): return "bu/ac"
    if _re.search(r"lb", n): return "lb/ac"
    if _re.search(r"sc|saca", n): return "sc/ha"
    if _re.search(r"kg", n): return "kg/ha"
    if _re.search(r"(^|_)t(_|/|$)|ton|mg_?ha|t_?ha", n): return "t/ha"
    v = valores[np.isfinite(valores) & (valores > 0)]
    med = float(np.median(v)) if v.size else 0
    return "kg/ha" if med > 400 else "t/ha" if med <= 25 else "sc/ha"


def _col_para_kg(v, unidade, cultura):
    if unidade == "bu/ac":
        return v * COL_BU_KG.get(_sem_acento(cultura or "").lower().strip(), 27.2155) * 2.47105
    return v * (COL_UNIDADES.get(unidade) or 1.0)


def _sem_acento(s):
    import unicodedata
    return "".join(c for c in unicodedata.normalize("NFD", str(s)) if unicodedata.category(c) != "Mn")


@app.post("/talhoes/{talhao_id}/colheita/previa")
async def colheita_previa(talhao_id: str, arquivo: UploadFile = File(...), usuario_id: str = Depends(get_usuario_atual)):
    """Lê o arquivo da colheitadeira e devolve os campos encontrados e as sugestões (produtividade, unidade, umidade, velocidade)."""
    _uuid_valido(talhao_id)
    bruto = await arquivo.read()
    if len(bruto) > 150_000_000:
        raise HTTPException(413, "Arquivo maior que 150 MB.")
    with _cursor_monit() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        geom = _geom_talhao(cur, talhao_id)
    xs, ys, campos, prj, origem = _col_ler(arquivo.filename, bruto)
    lon, lat, sistema = _col_coords(xs, ys, prj, geom)
    import shapely
    dentro = shapely.contains_xy(geom.buffer(0.0001), lon, lat)
    prod, umid, vel = _col_sugestoes(campos)
    resumo = []
    for c, v in campos.items():
        ok = v[np.isfinite(v)]
        resumo.append({"campo": c, "mediana": float(np.median(ok)) if ok.size else None, "minimo": float(ok.min()) if ok.size else None, "maximo": float(ok.max()) if ok.size else None})
    return {"pontos": int(len(xs)), "dentro": int(dentro.sum()), "sistema": sistema, "origem": origem, "campos": resumo,
            "campo_prod": prod, "unidade": _col_unidade(prod, campos[prod]) if prod else "kg/ha", "campo_umid": umid, "campo_vel": vel}


@app.post("/talhoes/{talhao_id}/colheita")
async def colheita_criar(talhao_id: str, arquivo: UploadFile = File(...), nome: str = Form(""), cad_safra_id: str = Form(""),
                         cultura: str = Form(""), campo_prod: str = Form(...), unidade: str = Form("kg/ha"), campo_umid: str = Form(""),
                         campo_vel: str = Form(""), data: str = Form(""), usuario_id: str = Depends(get_usuario_atual)):
    """Gera o mapa de colheita: limpeza dos dados, grade de 10 m e preenchimento das falhas por IDW."""
    import shapely
    from scipy.spatial import cKDTree
    from scipy.ndimage import median_filter
    _uuid_valido(talhao_id)
    if unidade not in COL_UNIDADES:
        raise HTTPException(400, "Unidade inválida.")
    bruto = await arquivo.read()
    if len(bruto) > 150_000_000:
        raise HTTPException(413, "Arquivo maior que 150 MB.")
    with _cursor_monit() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        geom = _geom_talhao(cur, talhao_id)
        cur.execute("SELECT area_ha FROM talhoes WHERE id = %s;", (talhao_id,))
        area_tal = float((cur.fetchone() or {}).get("area_ha") or 0)
        safra_id = _safra_do_talhao_por_cad(cur, talhao_id, usuario_id, cad_safra_id)[0] if cad_safra_id else None
    xs, ys, campos, prj, origem = _col_ler(arquivo.filename, bruto)
    if campo_prod not in campos:
        raise HTTPException(400, f"O campo de produtividade “{campo_prod}” não está no arquivo.")
    lon, lat, sistema = _col_coords(xs, ys, prj, geom)
    v = _col_para_kg(campos[campo_prod].astype(float), unidade, cultura)
    n0 = int(v.size)
    etapas = []
    ok = np.isfinite(v) & (v > 0) & np.isfinite(lon) & np.isfinite(lat)
    etapas.append(["Produtividade zero ou vazia", int(n0 - ok.sum())])
    dentro = shapely.contains_xy(geom.buffer(0.00008), lon, lat)
    etapas.append(["Fora do talhão", int((ok & ~dentro).sum())]); ok &= dentro
    vel = campos.get(campo_vel) if campo_vel else None
    if vel is not None:
        vv = vel[ok & np.isfinite(vel)]
        if vv.size > 20:
            med, mad = np.median(vv), np.median(np.abs(vv - np.median(vv))) * 1.4826
            ruim = ~np.isfinite(vel) | (vel <= 0) | ((np.abs(vel - med) > 3 * mad) if mad > 0 else False)
            etapas.append(["Velocidade anômala (parada, manobra)", int((ok & ruim).sum())]); ok &= ~ruim
    vv = v[ok]
    if vv.size < 10:
        raise HTTPException(422, "Sobraram menos de 10 pontos válidos dentro do talhão. Confira o campo de produtividade, a unidade e se o arquivo é deste talhão.")
    med, mad = float(np.median(vv)), float(np.median(np.abs(vv - np.median(vv))) * 1.4826)
    fora = (np.abs(v - med) > 3.5 * mad) | (v > 3 * med) if mad > 0 else (v > 3 * med)
    etapas.append(["Valores extremos (mediana ± 3,5 MAD)", int((ok & fora).sum())]); ok &= ~fora
    lon_v, lat_v, kg = lon[ok], lat[ok], v[ok]
    # grade de 10 m: mediana por célula, falhas preenchidas por IDW (12 vizinhos) e suavização leve 3×3
    tr, w, h, bounds = _grade_talhao(geom)
    rlon, rlat = tr.a, -tr.e
    col = np.floor((lon_v - bounds[0]) / rlon).astype(int); lin = np.floor((bounds[3] - lat_v) / rlat).astype(int)
    sel = (col >= 0) & (col < w) & (lin >= 0) & (lin < h)
    import pandas as _pd
    df = _pd.DataFrame({"k": lin[sel] * w + col[sel], "v": kg[sel]}).groupby("k")["v"].median()
    dentro_g = _mascara_talhao(geom, tr, w, h)
    grade = np.full(h * w, np.nan)
    grade[df.index.values] = df.values
    com = np.flatnonzero(np.isfinite(grade))
    alvo = np.flatnonzero(dentro_g.ravel() & ~np.isfinite(grade))
    if com.size and alvo.size:
        pts = np.c_[com % w, com // w]
        arv = cKDTree(pts)
        dist, ix = arv.query(np.c_[alvo % w, alvo // w], k=min(12, com.size))
        dist, ix = np.atleast_2d(dist), np.atleast_2d(ix)
        pw = 1.0 / np.maximum(dist, 0.5) ** 2
        grade[alvo] = (pw * grade[com][ix]).sum(1) / pw.sum(1)
    g2 = grade.reshape(h, w)
    cheio = np.where(np.isfinite(g2), g2, np.nanmedian(kg))
    suave = median_filter(cheio, size=3)
    g2 = np.where(dentro_g & np.isfinite(g2), suave, np.nan)
    gq = np.where(np.isfinite(g2), np.clip(np.round(g2), 0, 65534), 65535).astype("<u2")
    com_dado = np.zeros(h * w, bool); com_dado[df.index.values] = True
    area_col = float((com_dado & dentro_g.ravel()).sum() * (NDVI_RES_M ** 2) / 10000)
    st = {"media": float(kg.mean()), "mediana": float(np.median(kg)), "minimo": float(kg.min()), "maximo": float(kg.max()),
          "desvio": float(kg.std()), "p05": float(np.percentile(kg, 5)), "p95": float(np.percentile(kg, 95))}
    st["cv"] = st["desvio"] / st["media"] * 100 if st["media"] else None
    umid = campos.get(campo_umid) if campo_umid else None
    umid_m = float(np.nanmean(umid[ok])) if umid is not None and np.isfinite(umid[ok]).any() else None
    amostra = np.flatnonzero(np.ones(kg.size, bool))
    if amostra.size > 4000:
        amostra = np.sort(np.random.default_rng(1).choice(amostra, 4000, replace=False))
    pontos = [[round(float(lon_v[i]), 6), round(float(lat_v[i]), 6), int(round(kg[i]))] for i in amostra]
    info = {"origem": origem, "sistema": sistema, "campo_prod": campo_prod, "unidade_arquivo": unidade, "campo_umid": campo_umid or None,
            "campo_vel": campo_vel or None, "pontos_lidos": n0, "pontos_validos": int(kg.size), "filtros": etapas, "area_talhao": area_tal}
    with _cursor_monit() as cur:
        cur.execute("""INSERT INTO colheita_mapas (talhao_id, safra_id, nome, cultura, data, arquivo, info, media, mediana, minimo, maximo,
                         desvio, cv, p05, p95, umidade, area_colhida, largura, altura, bbox, grade, pontos)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id;""",
                    (talhao_id, safra_id, (nome or arquivo.filename or "Colheita")[:120], cultura[:60] or None, data or None, (arquivo.filename or "")[:200],
                     Json(info), st["media"], st["mediana"], st["minimo"], st["maximo"], st["desvio"], st["cv"], st["p05"], st["p95"], umid_m, area_col,
                     w, h, Json(bounds), _b64_grade(gq), Json(pontos)))
        cid = cur.fetchone()["id"]
    return {"id": str(cid), **st, "pontos_validos": int(kg.size), "pontos_lidos": n0, "filtros": etapas, "area_colhida": area_col, "sistema": sistema}


COL_LISTA = """c.id, c.talhao_id, c.safra_id, s.nome AS safra_nome, c.nome, c.cultura, c.data, c.arquivo, c.info, c.media, c.mediana, c.minimo,
               c.maximo, c.desvio, c.cv, c.p05, c.p95, c.umidade, c.area_colhida, c.largura, c.altura, c.bbox, c.criado_em"""


@app.get("/talhoes/{talhao_id}/colheita")
def colheita_listar(talhao_id: str, usuario_id: str = Depends(get_usuario_atual)):
    _uuid_valido(talhao_id)
    with _cursor_monit() as cur:
        if not _dono_talhao(cur, talhao_id, usuario_id):
            raise HTTPException(404, "Talhão não encontrado.")
        cur.execute(f"SELECT {COL_LISTA} FROM colheita_mapas c LEFT JOIN safras s ON s.id = c.safra_id WHERE c.talhao_id = %s ORDER BY coalesce(c.data, c.criado_em::date) DESC;", (talhao_id,))
        return cur.fetchall()


@app.get("/colheita/{cid}")
def colheita_obter(cid: str, usuario_id: str = Depends(get_usuario_atual)):
    _uuid_valido(cid)
    with _cursor_monit() as cur:
        cur.execute(f"SELECT {COL_LISTA}, c.grade, c.pontos FROM colheita_mapas c LEFT JOIN safras s ON s.id = c.safra_id WHERE c.id = %s;", (cid,))
        r = cur.fetchone()
        if not r or not _dono_talhao(cur, r["talhao_id"], usuario_id):
            raise HTTPException(404, "Mapa de colheita não encontrado.")
        return r


@app.delete("/colheita/{cid}")
def colheita_excluir(cid: str, usuario_id: str = Depends(get_usuario_atual)):
    _uuid_valido(cid)
    with _cursor_monit() as cur:
        cur.execute("SELECT talhao_id FROM colheita_mapas WHERE id = %s;", (cid,))
        r = cur.fetchone()
        if not r or not _dono_talhao(cur, r["talhao_id"], usuario_id):
            raise HTTPException(404, "Mapa de colheita não encontrado.")
        cur.execute("DELETE FROM colheita_mapas WHERE id = %s;", (cid,))
    return {"ok": True}
