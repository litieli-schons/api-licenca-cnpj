import os
import json
import sqlite3
import hashlib
import secrets
from datetime import date, datetime
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel


DB_PATH = os.getenv("LIC_DB_PATH", "licencas.db")

# Troque estes valores antes de colocar online.
ADMIN_TOKEN = os.getenv("LIC_ADMIN_TOKEN", "TROQUE_ESSE_TOKEN_ADMIN")
LICENSE_SECRET = os.getenv("LIC_SECRET", "TROQUE_ESSE_SEGREDO")


def conectar():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def inicializar_banco():
    with conectar() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS licencas (
                cliente_id TEXT PRIMARY KEY,
                chave_hash TEXT NOT NULL,
                ativo INTEGER NOT NULL DEFAULT 1,
                validade TEXT NOT NULL,
                max_maquinas INTEGER NOT NULL DEFAULT 1,
                maquinas_autorizadas TEXT NOT NULL DEFAULT '[]',
                observacao TEXT,
                criado_em TEXT NOT NULL,
                atualizado_em TEXT NOT NULL
            )
        """)
        conn.commit()


def hash_chave(chave: str) -> str:
    texto = f"{LICENSE_SECRET}:{chave}".encode("utf-8")
    return hashlib.sha256(texto).hexdigest()


def verificar_admin(x_admin_token: str):
    if not secrets.compare_digest(x_admin_token, ADMIN_TOKEN):
        raise HTTPException(status_code=401, detail="Token admin inválido.")


@asynccontextmanager
async def lifespan(app: FastAPI):
    inicializar_banco()
    yield


app = FastAPI(
    title="API de Licenças - Consulta CNPJ",
    version="1.0.0",
    lifespan=lifespan
)


class CriarLicencaRequest(BaseModel):
    cliente_id: str
    chave: str
    validade: str
    max_maquinas: int = 1
    ativo: bool = True
    observacao: Optional[str] = None


class AtualizarLicencaRequest(BaseModel):
    ativo: Optional[bool] = None
    validade: Optional[str] = None
    max_maquinas: Optional[int] = None
    observacao: Optional[str] = None
    limpar_maquinas: bool = False


class ValidarLicencaRequest(BaseModel):
    cliente_id: str
    chave: str
    maquina_id: str
    app_versao: Optional[str] = None


@app.get("/")
def raiz():
    return {
        "status": "online",
        "servico": "API de Licenças - Consulta CNPJ",
        "docs": "/docs"
    }


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/validar")
def validar_licenca(payload: ValidarLicencaRequest):
    cliente_id = payload.cliente_id.strip()
    chave = payload.chave.strip()
    maquina_id = payload.maquina_id.strip()

    if not cliente_id or not chave or not maquina_id:
        return {
            "permitido": False,
            "status": "dados_invalidos",
            "mensagem": "Cliente, chave ou máquina não informados."
        }

    with conectar() as conn:
        licenca = conn.execute(
            "SELECT * FROM licencas WHERE cliente_id = ?",
            (cliente_id,)
        ).fetchone()

        if licenca is None:
            return {
                "permitido": False,
                "status": "nao_encontrada",
                "mensagem": "Licença não encontrada."
            }

        chave_recebida_hash = hash_chave(chave)

        if not secrets.compare_digest(chave_recebida_hash, licenca["chave_hash"]):
            return {
                "permitido": False,
                "status": "chave_invalida",
                "mensagem": "Chave de licença inválida."
            }

        if int(licenca["ativo"]) != 1:
            return {
                "permitido": False,
                "status": "bloqueada",
                "mensagem": "Licença bloqueada. Entre em contato com o fornecedor."
            }

        try:
            validade = datetime.strptime(licenca["validade"], "%Y-%m-%d").date()
        except ValueError:
            return {
                "permitido": False,
                "status": "erro_validade",
                "mensagem": "Data de validade inválida no servidor."
            }

        if date.today() > validade:
            return {
                "permitido": False,
                "status": "expirada",
                "validade": licenca["validade"],
                "mensagem": "Licença expirada. Entre em contato para renovar."
            }

        try:
            maquinas = json.loads(licenca["maquinas_autorizadas"] or "[]")
        except Exception:
            maquinas = []

        if maquina_id not in maquinas:
            if len(maquinas) >= int(licenca["max_maquinas"]):
                return {
                    "permitido": False,
                    "status": "limite_maquinas",
                    "validade": licenca["validade"],
                    "mensagem": "Limite de máquinas autorizadas atingido."
                }

            maquinas.append(maquina_id)

            conn.execute(
                """
                UPDATE licencas
                SET maquinas_autorizadas = ?, atualizado_em = ?
                WHERE cliente_id = ?
                """,
                (
                    json.dumps(maquinas),
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    cliente_id
                )
            )
            conn.commit()

        return {
            "permitido": True,
            "status": "ativa",
            "cliente_id": cliente_id,
            "validade": licenca["validade"],
            "mensagem": "Licença ativa."
        }


@app.post("/admin/licencas")
def criar_licenca(payload: CriarLicencaRequest, x_admin_token: str = Header(...)):
    verificar_admin(x_admin_token)

    cliente_id = payload.cliente_id.strip()
    chave = payload.chave.strip()

    if not cliente_id or not chave:
        raise HTTPException(status_code=400, detail="cliente_id e chave são obrigatórios.")

    try:
        datetime.strptime(payload.validade, "%Y-%m-%d")
    except ValueError:
        raise HTTPException(status_code=400, detail="A validade deve estar no formato YYYY-MM-DD.")

    if payload.max_maquinas < 1:
        raise HTTPException(status_code=400, detail="max_maquinas deve ser pelo menos 1.")

    agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with conectar() as conn:
        try:
            conn.execute(
                """
                INSERT INTO licencas (
                    cliente_id,
                    chave_hash,
                    ativo,
                    validade,
                    max_maquinas,
                    maquinas_autorizadas,
                    observacao,
                    criado_em,
                    atualizado_em
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cliente_id,
                    hash_chave(chave),
                    1 if payload.ativo else 0,
                    payload.validade,
                    payload.max_maquinas,
                    "[]",
                    payload.observacao,
                    agora,
                    agora
                )
            )
            conn.commit()
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="Já existe uma licença para esse cliente_id.")

    return {
        "status": "criada",
        "cliente_id": cliente_id,
        "validade": payload.validade,
        "ativo": payload.ativo,
        "max_maquinas": payload.max_maquinas
    }


@app.patch("/admin/licencas/{cliente_id}")
def atualizar_licenca(
    cliente_id: str,
    payload: AtualizarLicencaRequest,
    x_admin_token: str = Header(...)
):
    verificar_admin(x_admin_token)

    with conectar() as conn:
        licenca = conn.execute(
            "SELECT * FROM licencas WHERE cliente_id = ?",
            (cliente_id,)
        ).fetchone()

        if licenca is None:
            raise HTTPException(status_code=404, detail="Licença não encontrada.")

        ativo = int(licenca["ativo"])
        validade = licenca["validade"]
        max_maquinas = int(licenca["max_maquinas"])
        observacao = licenca["observacao"]
        maquinas_autorizadas = licenca["maquinas_autorizadas"]

        if payload.ativo is not None:
            ativo = 1 if payload.ativo else 0

        if payload.validade is not None:
            try:
                datetime.strptime(payload.validade, "%Y-%m-%d")
            except ValueError:
                raise HTTPException(status_code=400, detail="A validade deve estar no formato YYYY-MM-DD.")
            validade = payload.validade

        if payload.max_maquinas is not None:
            if payload.max_maquinas < 1:
                raise HTTPException(status_code=400, detail="max_maquinas deve ser pelo menos 1.")
            max_maquinas = payload.max_maquinas

        if payload.observacao is not None:
            observacao = payload.observacao

        if payload.limpar_maquinas:
            maquinas_autorizadas = "[]"

        conn.execute(
            """
            UPDATE licencas
            SET ativo = ?,
                validade = ?,
                max_maquinas = ?,
                observacao = ?,
                maquinas_autorizadas = ?,
                atualizado_em = ?
            WHERE cliente_id = ?
            """,
            (
                ativo,
                validade,
                max_maquinas,
                observacao,
                maquinas_autorizadas,
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                cliente_id
            )
        )
        conn.commit()

    return {
        "status": "atualizada",
        "cliente_id": cliente_id,
        "ativo": bool(ativo),
        "validade": validade,
        "max_maquinas": max_maquinas,
        "maquinas_limpas": payload.limpar_maquinas
    }


@app.get("/admin/licencas")
def listar_licencas(x_admin_token: str = Header(...)):
    verificar_admin(x_admin_token)

    with conectar() as conn:
        rows = conn.execute(
            """
            SELECT
                cliente_id,
                ativo,
                validade,
                max_maquinas,
                maquinas_autorizadas,
                observacao,
                criado_em,
                atualizado_em
            FROM licencas
            ORDER BY criado_em DESC
            """
        ).fetchall()

    return [
        {
            "cliente_id": row["cliente_id"],
            "ativo": bool(row["ativo"]),
            "validade": row["validade"],
            "max_maquinas": row["max_maquinas"],
            "maquinas_autorizadas": json.loads(row["maquinas_autorizadas"] or "[]"),
            "observacao": row["observacao"],
            "criado_em": row["criado_em"],
            "atualizado_em": row["atualizado_em"]
        }
        for row in rows
    ]
