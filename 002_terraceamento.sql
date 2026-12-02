-- ============================================================
-- Módulo de terraceamento — rodar UMA vez no SQL Editor do Supabase.
-- Pode rodar de novo sem problema (IF NOT EXISTS).
-- ============================================================

-- Modelos digitais do terreno (MDT) de cada talhão.
-- A grade é guardada recortada pelo talhão, como Float32 compactado (gzip).
CREATE TABLE IF NOT EXISTS mdts (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    talhao_id     uuid NOT NULL REFERENCES talhoes(id) ON DELETE CASCADE,
    nome          text NOT NULL,
    origem        text NOT NULL DEFAULT 'geotiff',   -- geotiff | srtm
    largura       integer NOT NULL,                  -- colunas
    altura        integer NOT NULL,                  -- linhas
    x0            double precision NOT NULL,         -- coordenada do centro da célula (0,0)
    y0            double precision NOT NULL,
    dx            double precision NOT NULL,
    dy            double precision NOT NULL,
    crs           jsonb NOT NULL,                    -- {kind, zone, south, datum, epsg}
    resolucao_m   real,
    zmin          real,
    zmax          real,
    area_ha       real,
    dados         bytea NOT NULL,
    criado_em     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS mdts_talhao_idx ON mdts(talhao_id);

-- Projetos de terraceamento.
CREATE TABLE IF NOT EXISTS projetos_terraceamento (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    talhao_id      uuid NOT NULL REFERENCES talhoes(id) ON DELETE CASCADE,
    safra_id       uuid REFERENCES safras(id) ON DELETE SET NULL,
    mdt_id         uuid REFERENCES mdts(id) ON DELETE SET NULL,
    nome           text NOT NULL,
    tipo           text NOT NULL DEFAULT 'nivel' CHECK (tipo IN ('nivel','gradiente','misto')),
    responsavel    text NOT NULL DEFAULT '',
    parametros     jsonb NOT NULL DEFAULT '{}'::jsonb,
    estado         jsonb NOT NULL DEFAULT '[]'::jsonb,   -- linhas no formato do editor
    status         text NOT NULL DEFAULT 'rascunho',
    criado_em      timestamptz NOT NULL DEFAULT now(),
    atualizado_em  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS projetos_terraceamento_talhao_idx ON projetos_terraceamento(talhao_id);

-- Linhas demarcadas, com geometria 3D (lon, lat, cota) para consultas no PostGIS.
CREATE TABLE IF NOT EXISTS linhas_terraco (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    projeto_id         uuid NOT NULL REFERENCES projetos_terraceamento(id) ON DELETE CASCADE,
    numero             integer NOT NULL,
    tipo               text NOT NULL CHECK (tipo IN ('nivel','gradiente')),
    cota               real NOT NULL,
    gradiente_pct      real,
    gradiente_medido   real,
    sentido            text,
    comprimento_m      real,
    declividade_media  real,
    alertas            jsonb NOT NULL DEFAULT '[]'::jsonb,
    geom               geometry(LineStringZ, 4326) NOT NULL
);
CREATE INDEX IF NOT EXISTS linhas_terraco_projeto_idx ON linhas_terraco(projeto_id);
CREATE INDEX IF NOT EXISTS linhas_terraco_geom_idx ON linhas_terraco USING gist(geom);
