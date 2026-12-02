-- ============================================================
-- Cadastros básicos (safras, culturas/cultivares, fertilizantes e corretivos)
-- Rodar UMA vez no SQL Editor do Supabase. Pode rodar de novo sem problema.
-- ============================================================

CREATE TABLE IF NOT EXISTS cad_safras (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    usuario_id   uuid NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
    nome         text NOT NULL,                 -- ex.: 2026/27
    data_inicio  date,
    data_fim     date,
    criado_em    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (usuario_id, nome)
);

CREATE TABLE IF NOT EXISTS cad_culturas (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    usuario_id   uuid NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
    nome         text NOT NULL,
    criado_em    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (usuario_id, nome)
);

CREATE TABLE IF NOT EXISTS cad_cultivares (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    cultura_id   uuid NOT NULL REFERENCES cad_culturas(id) ON DELETE CASCADE,
    nome         text NOT NULL,
    ciclo        text NOT NULL DEFAULT '',      -- ex.: precoce, 120 dias, GM 5.9
    criado_em    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (cultura_id, nome)
);

-- Fertilizantes e corretivos: garantias em % (N, P2O5, K2O, S, CaO, MgO) e PRNT dos corretivos.
CREATE TABLE IF NOT EXISTS cad_insumos (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    usuario_id   uuid NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
    tipo         text NOT NULL CHECK (tipo IN ('fertilizante','corretivo')),
    nome         text NOT NULL,
    n            real NOT NULL DEFAULT 0,
    p2o5         real NOT NULL DEFAULT 0,
    k2o          real NOT NULL DEFAULT 0,
    s            real NOT NULL DEFAULT 0,
    cao          real NOT NULL DEFAULT 0,
    mgo          real NOT NULL DEFAULT 0,
    prnt         real,
    criado_em    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (usuario_id, nome)
);

-- A safra de cada talhão passa a apontar para os cadastros (os textos antigos continuam).
ALTER TABLE safras ADD COLUMN IF NOT EXISTS cad_safra_id uuid REFERENCES cad_safras(id) ON DELETE SET NULL;
ALTER TABLE safras ADD COLUMN IF NOT EXISTS cultura_id   uuid REFERENCES cad_culturas(id) ON DELETE SET NULL;
ALTER TABLE safras ADD COLUMN IF NOT EXISTS cultivar_id  uuid REFERENCES cad_cultivares(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS safras_cad_safra_idx ON safras(cad_safra_id);
