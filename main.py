from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from sqlmodel import SQLModel, Field, create_engine, Session, select
from typing import Optional
from pydantic import BaseModel
import bcrypt
from jose import jwt, JWTError
from datetime import datetime, timedelta, timezone
from enum import Enum
import httpx
from google.oauth2 import id_token
from google.auth.transport import requests as google_requests
from dotenv import load_dotenv
import os

load_dotenv()

app = FastAPI()

# todos los Enums que hayan en el proyecto van aquí, para que estén centralizados y sean fáciles de mantener
class Unidad(str, Enum):
    kg = "kg"
    litros = "litros"
    unidades = "unidades"

class TipoNegocio(str, Enum):
    almacen = "almacen"
    panaderia = "panaderia"
    ropa = "ropa"
    distribuidor = "distribuidor"
    otro = "otro"

class CategoriaGasto(str, Enum):
    luz = "luz"
    gas = "gas"
    internet = "internet"
    agua = "agua"
    sueldos = "sueldos"
    insumos = "insumos"
    otros = "otros"




class TipoPago(str, Enum):
    efectivo = "efectivo"
    debito = "debito"
    credito = "credito"
    transferencia = "transferencia"

class Usuario(SQLModel, table=True):
    id_usuario: Optional[int] = Field(default=None, primary_key=True)
    nombre_usuario: str
    hash_contraseña: str
    negocio: TipoNegocio

class Producto(SQLModel, table=True):
    id_producto: Optional[int] = Field(default=None, primary_key=True)
    nombre_producto: str
    precio: float
    cantidad_stock: float
    unidad: Unidad = Field(default=Unidad.unidades)
    codigo_barras: Optional[str] = Field(default=None)
    precio_costo: Optional[float] = Field(default=None)

class Venta(SQLModel, table=True):
    id_venta: Optional[int] = Field(default=None, primary_key=True)
    fecha_hora: datetime = Field(default_factory=datetime.now)
    id_usuario: int = Field(foreign_key="usuario.id_usuario")
    total: float
    tipo_pago: TipoPago

class DetalleVenta(SQLModel, table=True):
    id_detalle: Optional[int] = Field(default=None, primary_key=True)
    id_venta: int = Field(foreign_key="venta.id_venta")
    id_producto: int = Field(foreign_key="producto.id_producto")
    cantidad: float
    precio_unitario: float

class Caja(SQLModel, table=True):
    id_caja: Optional[int] = Field(default=None, primary_key=True)
    fecha_hora_apertura: datetime = Field(default_factory=datetime.now)
    fecha_hora_cierre: Optional[datetime] = Field(default=None)
    total_ventas: float = Field(default=0.0)
    total_efectivo: float = Field(default=0.0)
    total_debito: float = Field(default=0.0)
    total_credito: float = Field(default=0.0)
    total_transferencia: float = Field(default=0.0)

class Gasto(SQLModel, table=True):
    id_gasto: Optional[int] = Field(default=None, primary_key=True)
    fecha_hora: datetime = Field(default_factory=datetime.now)
    categoria: CategoriaGasto
    total: float
    descripcion: Optional[str] 

# Modelos de datos

class CrearUsuario(BaseModel):
    nombre_usuario: str
    contraseña: str
    negocio: TipoNegocio


class CrearProducto(BaseModel):
    nombre_producto: str
    precio: float
    cantidad_stock: float
    unidad: Unidad = Unidad.unidades
    codigo_barras: Optional[str] = None
    costo: Optional[str] = None

class DetalleVentaCrear(BaseModel):
    id_producto: int
    cantidad: float
    precio_unitario: float

class CrearVenta(BaseModel):
    id_usuario: int
    total: float
    tipo_pago: TipoPago
    detalles: list[DetalleVentaCrear]

class CrearGasto(BaseModel):
    categoria: CategoriaGasto
    total: float
    descripcion: Optional[str] = None



# Configuración de la base de datos
database_url = "sqlite:///negocito.db"
engine = create_engine(database_url, echo=True)

def crear_db():
    SQLModel.metadata.create_all(engine)

# Esto crea la base de datos al iniciar la aplicación
@app.on_event("startup")
def on_startup():
    crear_db()

# configuraciónes de autenticacion

MERCADOPAGO_ACCESS_TOKEN = os.getenv("MERCADOPAGO_ACCESS_TOKEN")
SECRET_KEY = os.getenv("SECRET_KEY")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")


# configuraciones de autenticacion de google
GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID")
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET")
GOOGLE_REDIRECT_URI = "http://localhost:8000/auth/google/callback"

def hashear_contraseña(contraseña: str) -> str:
    return bcrypt.hashpw(contraseña.encode(), bcrypt.gensalt()).decode()

def verificar_contraseña(contraseña: str, hash_contraseña: str) -> bool:
    return bcrypt.checkpw(contraseña.encode(), hash_contraseña.encode())

def crear_token(data:dict) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def verificar_token(token: str) -> dict:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user = payload.get("sub")
        if user is None:
            raise HTTPException(status_code=401, detail="Token inválido")
        return user
    except JWTError:
        raise HTTPException(status_code=401, detail="Token inválido")
    
def obtener_usuario(token: str = Depends(oauth2_scheme)) -> Usuario:
    username = verificar_token(token)
    with Session(engine) as session:
        statement = select(Usuario).where(Usuario.nombre_usuario == username)
        usuario = session.exec(statement).first()
        if usuario is None:
            raise HTTPException(status_code=401, detail="Usuario no encontrado")
        return usuario



# aca van los endpoints de USUARIOS y AUTENTICACION

@app.post("/usuarios", tags=["Usuarios"])
def crear_usuario(usuario: CrearUsuario):
    with Session(engine) as session:
        usuario_existente = session.exec(select(Usuario).where(Usuario.nombre_usuario == usuario.nombre_usuario)).first()
        if usuario_existente:
            raise HTTPException(status_code=400, detail="El nombre de usuario ya existe")
        contrasenia_hasheada = hashear_contraseña(usuario.contraseña)
        nuevo_usuario = Usuario(nombre_usuario=usuario.nombre_usuario, hash_contraseña=contrasenia_hasheada, negocio=usuario.negocio)
        session.add(nuevo_usuario)
        session.commit()
        session.refresh(nuevo_usuario)
        return nuevo_usuario

@app.post("/login", tags=["Autenticación"])
def login(formulario: OAuth2PasswordRequestForm = Depends()):
    with Session(engine) as session:
        usuario = session.exec(select(Usuario).where(Usuario.nombre_usuario == formulario.username)).first()
        if not usuario or not verificar_contraseña(formulario.password, usuario.hash_contraseña):
            raise HTTPException(status_code=401, detail="Usuario o contraseña incorrectos")
        token= crear_token({"sub": usuario.nombre_usuario})
        return {"access_token": token, "token_type": "bearer"}
    
@app.get("/auth/google", tags=["Autenticación"])
def login_google():
    google_auth_url = (
        "https://accounts.google.com/o/oauth2/v2/auth"
        f"?client_id={GOOGLE_CLIENT_ID}"
        f"&redirect_uri={GOOGLE_REDIRECT_URI}"
        "&response_type=code"
        "&scope=openid email profile"
    )
    from fastapi.responses import RedirectResponse
    return RedirectResponse(google_auth_url)

@app.get("/auth/google/callback", tags=["Autenticación"])
async def google_callback(code: str):
    async with httpx.AsyncClient() as client:
        token_response = await client.post(
            "https://oauth2.googleapis.com/token",
            data={
                "code": code,
                "client_id": GOOGLE_CLIENT_ID,
                "client_secret": GOOGLE_CLIENT_SECRET,
                "redirect_uri": GOOGLE_REDIRECT_URI,
                "grant_type": "authorization_code"
            }
        )
        token_data = token_response.json()
        id_info = id_token.verify_oauth2_token(
            token_data["id_token"],
            google_requests.Request(),
            GOOGLE_CLIENT_ID
        )
        email = id_info["email"]
        nombre = id_info["name"]
        with Session(engine) as session:
            usuario = session.exec(select(Usuario).where(Usuario.nombre_usuario == email)).first()
            if not usuario:
                nuevo_usuario = Usuario(
                    nombre_usuario=email,
                    hash_contraseña="google_auth",
                    negocio=TipoNegocio.otro
                )
                session.add(nuevo_usuario)
                session.commit()
                session.refresh(nuevo_usuario)
                usuario = nuevo_usuario
            token = crear_token({"sub": usuario.nombre_usuario})
            return {"access_token": token, "token_type": "bearer"}



# aca van los endpoints de PRODUCTOS (TIENEN QUE ESTAR PROTEGIDOS)
@app.post("/productos", tags=["Productos"])
def crear_producto(producto: CrearProducto, usuario: Usuario = Depends(obtener_usuario)):
    with Session(engine) as session:
        nuevo_producto = Producto(
            nombre_producto=producto.nombre_producto,
            precio=producto.precio,
            cantidad_stock=producto.cantidad_stock,
            unidad=producto.unidad,
            codigo_barras=producto.codigo_barras,
            precio_costo=producto.costo
            )
        session.add(nuevo_producto)
        session.commit()
        session.refresh(nuevo_producto)
        return nuevo_producto

@app.get("/productos", tags=["Productos"])
def listar_productos(usuario: Usuario = Depends(obtener_usuario)):
    with Session(engine) as session:
        productos = session.exec(select(Producto)).all()
        return productos
    
@app.get("/productos/{id_producto}", tags=["Productos"])
def obtener_producto(id_producto: int, usuario: Usuario = Depends(obtener_usuario)):
    with Session(engine) as session:
        producto = session.get(Producto, id_producto)
        if not producto:
            raise HTTPException(status_code=404, detail="Producto no encontrado")
        return producto

@app.put("/productos/{id_producto}", tags=["Productos"])
def actualizar_producto(id_producto: int, producto: CrearProducto, usuario: Usuario = Depends(obtener_usuario)):
    with Session(engine) as session:
        producto_existente = session.get(Producto, id_producto)
        if not producto_existente:
            raise HTTPException(status_code=404, detail="Producto no encontrado")
        producto_existente.nombre_producto = producto.nombre_producto
        producto_existente.precio = producto.precio
        producto_existente.cantidad_stock = producto.cantidad_stock
        producto_existente.unidad = producto.unidad
        producto_existente.codigo_barras = producto.codigo_barras
        session.add(producto_existente)
        session.commit()
        session.refresh(producto_existente)
        return producto_existente


@app.get("/productos/{id_producto}/ganancia", tags=["Productos"])
def calcular_ganancia(id_producto: int, usuario: Usuario = Depends(obtener_usuario)):
    with Session(engine) as session:
        producto = session.get(Producto, id_producto)
        if not producto:
            raise HTTPException(status_code=404, detail="Producto no encontrado")
        if producto.precio_costo is None:
            raise HTTPException(status_code=400, detail="El producto no tiene precio de costo definido")
        ganancia = producto.precio - producto.precio_costo
        return {"producto": producto.nombre_producto, "precio": producto.precio, "balance": ganancia}

@app.delete("/productos/{id_producto}", tags=["Productos"])
def eliminar_producto(id_producto: int, usuario: Usuario = Depends(obtener_usuario)):
    with Session(engine) as session:
        producto_existente = session.get(Producto, id_producto)
        if not producto_existente:
            raise HTTPException(status_code=404, detail="Producto no encontrado")
        session.delete(producto_existente)
        session.commit()
        return {"detail": "Producto eliminado"}


# aca van los endpoints de VENTAS (TIENEN QUE ESTAR PROTEGIDOS)
@app.post("/ventas", tags=["Ventas"])
def crear_venta(venta: CrearVenta, usuario: Usuario = Depends(obtener_usuario)):
    with Session(engine) as session:
        nueva_venta = Venta(id_usuario=usuario.id_usuario, total=venta.total, tipo_pago=venta.tipo_pago)
        session.add(nueva_venta)
        session.commit()
        session.refresh(nueva_venta)  
        
        for detalle in venta.detalles:
            nuevo_detalle = DetalleVenta(
                id_venta=nueva_venta.id_venta,
                id_producto=detalle.id_producto,
                cantidad=detalle.cantidad,
                precio_unitario=detalle.precio_unitario
            )
            session.add(nuevo_detalle)
            producto = session.get(Producto, detalle.id_producto)
            if producto:
                producto.cantidad_stock -= detalle.cantidad
            else:
                raise HTTPException(status_code=404, detail=f"Producto con id {detalle.id_producto} no encontrado")
            session.add(producto)
        session.commit()
        return nueva_venta
    
@app.get("/pagos/{pago_id}", tags=["Pagos"])
async def verificar_pago(pago_id: str, usuario: Usuario = Depends(obtener_usuario)):
    async with httpx.AsyncClient() as client:
        respuesta = await client.get(
            f"https://api.mercadopago.com/v1/payments/{pago_id}",
            headers={"Authorization": f"Bearer {MERCADOPAGO_ACCESS_TOKEN}"},
            follow_redirects=True
        )
        if respuesta.status_code != 200:
            raise HTTPException(status_code=502, detail=f"Error al consultar MercadoPago: {respuesta.status_code}")
        return respuesta.json()

@app.get("/ventas", tags=["Ventas"])
def listar_ventas(usuario: Usuario = Depends(obtener_usuario)):
    with Session(engine) as session:
        ventas = session.exec(select(Venta)).all()
        return ventas


@app.get("/ventas/reporte", tags=["Ventas"])
def reporte_ventas(fecha_inicio: datetime, fecha_fin: datetime, usuario: Usuario = Depends(obtener_usuario)):
    with Session(engine) as session:
        ventas = session.exec(select(Venta).where(Venta.fecha_hora >= fecha_inicio, Venta.fecha_hora <= fecha_fin)).all()
        total_ventas = sum(venta.total for venta in ventas)
        return {"total_ventas": total_ventas, "cantidad_ventas": len(ventas), "ventas": ventas}

@app.get("/ventas/{id_venta}", tags=["Ventas"])
def obtener_venta(id_venta: int, usuario: Usuario = Depends(obtener_usuario)):
    with Session(engine) as session:
        venta = session.get(Venta, id_venta)
        if not venta:
            raise HTTPException(status_code=404, detail="Venta no encontrada")
        detalles = session.exec(select(DetalleVenta).where(DetalleVenta.id_venta == id_venta)).all()
        return {"venta": venta, "detalles": detalles}
    
# endpoints de CAJA (TIENEN QUE ESTAR PROTEGIDOS)
@app.post("/caja/abrir", tags=["Caja"])
def abrir_caja(usuario: Usuario = Depends(obtener_usuario)):
    with Session(engine) as session:
        caja_abierta = session.exec(select(Caja).where(Caja.fecha_hora_cierre == None)).first()
        if caja_abierta:
            raise HTTPException(status_code=400, detail="Ya hay una caja abierta")
        nueva_caja = Caja()
        session.add(nueva_caja)
        session.commit()
        session.refresh(nueva_caja)
        return nueva_caja

@app.post("/caja/cerrar/{id_caja}", tags=["Caja"])
def cerrar_caja(id_caja: int, usuario: Usuario = Depends(obtener_usuario)):
    with Session(engine) as session:
        caja = session.get(Caja, id_caja)
        if not caja:
            raise HTTPException(status_code=404, detail="Caja no encontrada")
        if caja.fecha_hora_cierre is not None:
            raise HTTPException(status_code=400, detail="La caja ya está cerrada")
        
        ventas = session.exec(select(Venta).where(Venta.fecha_hora >= caja.fecha_hora_apertura)).all()
        for venta in ventas:
            if venta.tipo_pago == TipoPago.efectivo:
                caja.total_efectivo += venta.total
            elif venta.tipo_pago == TipoPago.debito:
                caja.total_debito += venta.total
            elif venta.tipo_pago == TipoPago.credito:
                caja.total_credito += venta.total
            elif venta.tipo_pago == TipoPago.transferencia:
                caja.total_transferencia += venta.total
            caja.total_ventas += venta.total
        
        caja.fecha_hora_cierre = datetime.now()
        session.add(caja)
        session.commit()
        session.refresh(caja)
        return caja
    
@app.post("/gastos", tags=["Gastos"])
def crear_gasto(gasto: CrearGasto, usuario: Usuario = Depends(obtener_usuario)):
    with Session(engine) as session:
        nuevo_gasto = Gasto(descripcion=gasto.descripcion,
                             total=gasto.total,
                             categoria=gasto.categoria)
        session.add(nuevo_gasto)
        session.commit()
        session.refresh(nuevo_gasto)
        return nuevo_gasto
    
@app.get("/gastos", tags=["Gastos"])
def listar_gastos(usuario: Usuario = Depends(obtener_usuario)):
    with Session(engine) as session:
        gastos = session.exec(select(Gasto)).all()
        return gastos


@app.get("/inflacion", tags=["Reportes"])
async def obtener_inflacion(usuario: Usuario = Depends(obtener_usuario)):
    async with httpx.AsyncClient() as client:
        respuesta = await client.get("https://api.argentinadatos.com/v1/finanzas/indices/inflacion", follow_redirects=True)
        if respuesta.status_code != 200:
            raise HTTPException(status_code=502, detail=f"Error al consultar la API: {respuesta.status_code}")
        data = respuesta.json()
        return data[-12:]
    
