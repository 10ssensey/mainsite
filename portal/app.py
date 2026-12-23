"""tenssense invite-only pilot. Run behind a TLS reverse proxy."""
import argparse
import contextlib
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sqlite3
import subprocess
import time
import uuid
from getpass import getpass
from pathlib import Path
from urllib.parse import urlparse, parse_qs

from fastapi import FastAPI, Request, HTTPException, Form, UploadFile, File
from fastapi.responses import HTMLResponse, RedirectResponse, FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

ROOT = Path(__file__).parent
DATA = Path(os.environ.get("TENSSENSE_DATA", ROOT / "data")).resolve()
DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
UPLOADS = DATA / "uploads"
UPLOADS.mkdir(mode=0o700, exist_ok=True)
PREVIEWS = DATA / "previews"
PREVIEWS.mkdir(mode=0o700, exist_ok=True)
DB = DATA / "portal.sqlite3"
SECURE = os.environ.get("TENSSENSE_INSECURE_LOCAL") != "1"
LIMIT = 100 * 1024 * 1024
PREVIEW_LIMIT = 30 * 1024 * 1024
PREVIEW_MAX_SECONDS = 90
TTL = 7 * 86400
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")

@contextlib.contextmanager
def db():
    c = sqlite3.connect(DB, timeout=15)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    try:
        yield c
        c.commit()
    finally:
        c.close()

def init():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL,
          name TEXT NOT NULL, password TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('owner','coach','student')),
          coach_id INTEGER REFERENCES users(id), created INTEGER NOT NULL, ntrp TEXT DEFAULT '', active_seconds INTEGER DEFAULT 0,
          last_heartbeat INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, uid INTEGER REFERENCES users(id) ON DELETE CASCADE,
          csrf TEXT NOT NULL, expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS lessons(id INTEGER PRIMARY KEY, title TEXT NOT NULL, youtube TEXT DEFAULT '', task TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS submissions(id INTEGER PRIMARY KEY, student INTEGER REFERENCES users(id), lesson INTEGER REFERENCES lessons(id),
          file TEXT UNIQUE NOT NULL, mime TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
          feedback TEXT DEFAULT '', created INTEGER NOT NULL,
          CHECK(status IN ('pending','approved','revision')));
        CREATE UNIQUE INDEX IF NOT EXISTS one_pending ON submissions(student,lesson) WHERE status='pending';
        CREATE TABLE IF NOT EXISTS attempts(key TEXT PRIMARY KEY, count INTEGER NOT NULL, window INTEGER NOT NULL);
        """)
        # Add fields to existing pilot databases without resetting lesson progress.
        c.execute("BEGIN IMMEDIATE")
        columns={r["name"] for r in c.execute("PRAGMA table_info(lessons)")}
        for name in ("summary","essence","preview"):
            if name not in columns:
                c.execute(f"ALTER TABLE lessons ADD COLUMN {name} TEXT NOT NULL DEFAULT ''")
        c.executemany("INSERT OR IGNORE INTO lessons(id,title) VALUES(?,?)",[(i,f"Урок {(i-1)%7+1}") for i in range(1,50)])
init()

def esc(s): return html.escape(str(s or ""), quote=True)
def now(): return int(time.time())
def digest(s): return hashlib.sha256(s.encode()).hexdigest()
def pw_hash(password):
    salt = secrets.token_hex(16)
    value = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1).hex()
    return salt + ":" + value

def pw_check(password, saved):
    try:
        salt, val = saved.split(":")
        calc = hashlib.scrypt(password.encode(),salt=bytes.fromhex(salt),n=2**14,r=8,p=1).hex()
        return hmac.compare_digest(calc,val)
    except ValueError: return False

def add_user(c,email,name,password,role,coach_id=None):
    email=email.strip().lower(); name=name.strip()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+",email) or len(email)>254 or not name or len(name)>100 or not 12<=len(password)<=128:
        raise HTTPException(400,"Проверьте почту, имя и пароль (12–128 символов).")
    if role not in ("owner","coach","student"): raise HTTPException(400)
    if role=="student" and coach_id and not c.execute("SELECT 1 FROM users WHERE id=? AND role='coach'",(coach_id,)).fetchone(): raise HTTPException(400)
    try: c.execute("INSERT INTO users(email,name,password,role,coach_id,created) VALUES(?,?,?,?,?,?)",(email,name,pw_hash(password),role,coach_id,now()))
    except sqlite3.IntegrityError: raise HTTPException(409,"Почта уже используется.")

def current(r,c):
    raw=r.cookies.get("ts_session","")
    if len(raw)>128: return None
    return c.execute("SELECT u.*,s.csrf FROM users u JOIN sessions s ON s.uid=u.id WHERE s.token=? AND s.expires>?",(digest(raw),now())).fetchone()

def require(r,c,roles=None):
    u=current(r,c)
    if not u: raise HTTPException(401,"Войдите в личный кабинет.")
    if roles and u["role"] not in roles: raise HTTPException(403)
    return u

def csrf(u,token):
    if not hmac.compare_digest(u["csrf"],token): raise HTTPException(403,"Сессия устарела.")

def field(u): return f'<input type="hidden" name="csrf_token" value="{esc(u["csrf"])}">'
def redirect(): return RedirectResponse("/",303)
def page(title,body,u=None,status_code=200,lesson_player=False):
    nav = '<a href="/">tenssense<span>.</span></a>'
    if u: nav+=f'<div class="nav-user">{esc(u["name"])} <form action="/logout" method="post">{field(u)}<button class="quiet">Выйти</button></form></div>'
    heartbeat = f'<script src="/static/activity.js" data-csrf="{esc(u["csrf"])}" defer></script>' if u and u["role"]=="student" else ''
    return HTMLResponse(f'<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{esc(title)} · tenssense</title><link rel="stylesheet" href="/static/style.css"></head><body><header>{nav}</header><main>{body}</main>{heartbeat}{"<script src=/static/lesson.js defer></script>" if lesson_player else ""}</body></html>',status_code=status_code)

@app.middleware("http")
async def headers(request,call_next):
    response=await call_next(request)
    response.headers["Cache-Control"]="no-store"
    response.headers["X-Content-Type-Options"]="nosniff"
    response.headers["Referrer-Policy"]="strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"]="default-src 'self'; frame-src https://www.youtube.com https://www.youtube-nocookie.com; frame-ancestors 'none'; style-src 'self'; script-src 'self'; form-action 'self'; base-uri 'none'; object-src 'none'"
    if SECURE: response.headers["Strict-Transport-Security"]="max-age=31536000"
    return response

@app.exception_handler(HTTPException)
async def err(r,e):
    return page("Ошибка",f'<section class="panel"><h1>{e.status_code}</h1><p>{esc(e.detail)}</p><a class="button" href="/">Вернуться</a></section>',status_code=e.status_code) if e.status_code!=401 else RedirectResponse("/",303)

@app.get("/")
def home(r:Request):
    with db() as c:
        u=current(r,c)
        if not u: 
            return page("Вход",'<section class="login panel"><small>ЛИЧНЫЙ КАБИНЕТ</small><h1>Твой путь<br>в теннисе.</h1><p>Войди, чтобы продолжить обучение.</p><form action="/login" method="post"><label>Электронная почта<input name="email" type="email" required autocomplete="username"></label><label>Пароль<input name="password" type="password" required autocomplete="current-password" maxlength="128"></label><button>Войти →</button></form></section>')
        if u["role"]=="student": return student(c,u)
        return coach(c,u)

@app.post("/login")
def login(r:Request,email:str=Form(),password:str=Form()):
    # Reject cross-origin HTML forms (including login CSRF).
    origin=r.headers.get("origin")
    expected=os.environ.get("TENSSENSE_ORIGIN",str(r.base_url).rstrip("/"))
    if origin and origin!=expected: raise HTTPException(403)
    if len(email)>254 or len(password)>128: raise HTTPException(400)
    with db() as c:
        key=digest((r.client.host if r.client else "")+"|"+email.lower().strip())
        t=now()
        c.execute("DELETE FROM attempts WHERE window<?",(t-900,))
        row=c.execute("SELECT count FROM attempts WHERE key=?",(key,)).fetchone()
        if row and row["count"]>=8: raise HTTPException(429,"Попробуйте через 15 минут.")
        c.execute("INSERT INTO attempts VALUES(?,1,?) ON CONFLICT(key) DO UPDATE SET count=count+1",(key,t))
        u=c.execute("SELECT * FROM users WHERE email=?",(email.strip().lower(),)).fetchone()
        if not u or not pw_check(password,u["password"]):
            c.commit()
            return page("Вход",'<section class="panel"><h1>Не удалось войти</h1><p>Проверьте почту и пароль.</p><a class="button" href="/">Повторить</a></section>')
        raw=secrets.token_urlsafe(32)
        c.execute("DELETE FROM sessions WHERE expires<?",(t,))
        c.execute("INSERT INTO sessions VALUES(?,?,?,?)",(digest(raw),u["id"],secrets.token_urlsafe(32),t+TTL))
        response=redirect(); response.set_cookie("ts_session",raw,httponly=True,secure=SECURE,samesite="lax",max_age=TTL)
        return response

@app.post("/logout")
def logout(r:Request,csrf_token:str=Form()):
    with db() as c:
        u=require(r,c); csrf(u,csrf_token)
        c.execute("DELETE FROM sessions WHERE token=?",(digest(r.cookies["ts_session"]),))
    response=redirect();response.delete_cookie("ts_session");return response

def next_lesson(c,uid):
    done={x[0] for x in c.execute("SELECT DISTINCT lesson FROM submissions WHERE student=? AND status='approved'",(uid,))}
    return next((i for i in range(1,50) if i not in done),50),done

def student(c,u):
    active,done=next_lesson(c,u["id"])
    module=min(7,(active-1)//7+1)
    trail=''.join(f'<div class="chapter"><b>Модуль {m}</b><div class="lesson-dots">'+''.join(f'<a class="dot {"done" if i in done else "current" if i==active else "locked"}" {"href=/lesson/"+str(i) if i<=active else ""}>{(i-1)%7+1}</a>' for i in range((m-1)*7+1,m*7+1))+'</div></div>' for m in range(1,8))
    days=(now()-u["created"])//86400+1
    ntrp=esc(u["ntrp"] or "Не определён")
    card=f'<h2>Модуль {module} · Урок {(active-1)%7+1}</h2><p>Посмотри урок, выполни задание и отправь видео тренеру.</p><a class="button" href="/lesson/{active}">Продолжить →</a>' if active<=49 else '<h2>Все уроки пройдены!</h2>'
    return page("Мой путь",f'<div class="eyebrow">ТВОЙ ПРОГРЕСС</div><h1>Привет, {esc(u["name"])}.</h1><div class="stats"><section><small>ИНДЕКС TENSSENSE</small><strong class="skill-index">{len(done)}<em> баллов</em></strong><progress aria-label="Пройдено уроков" value="{len(done)}" max="49"></progress><small class="completed-count">{len(done)} из 49 уроков</small></section><section><small>ДЕНЬ В ПРОГРАММЕ</small><strong>{days}</strong></section><section><small>ВРЕМЯ В КАБИНЕТЕ</small><strong>{u["active_seconds"]//60}<em> мин</em></strong></section><section><small>NTRP</small><strong class="ntrp">{ntrp}</strong></section></div><section class="feature panel">{card}</section><h2>Маршрут обучения</h2><section class="panel">{trail}</section>',u)

def allowed_lesson(c,u,lesson_id):
    if not 1<=lesson_id<=49: raise HTTPException(404)
    if u["role"]=="student" and lesson_id>min(next_lesson(c,u["id"])[0],49):
        raise HTTPException(403,"Урок пока закрыт.")
    return c.execute("SELECT * FROM lessons WHERE id=?",(lesson_id,)).fetchone()

def preview_player(l):
    if not l["preview"]:
        return '<div class="preview-placeholder" aria-hidden="true"><span>▶</span></div><p class="preview-caption">Минутное видео ещё не добавлено.</p>'
    return f"""
    <div class="round-player" data-round-player>
        <div class="round-stage">
            <video controls playsinline preload="metadata" src="/lesson/{l["id"]}/preview" aria-label="Краткое видео урока"></video>
            <button type="button" class="round-toggle" aria-label="Воспроизвести краткое видео" hidden>▶</button>
        </div>
        <div class="round-controls" hidden>
            <input type="range" aria-label="Позиция воспроизведения" min="0" max="100" step="0.1" value="0">
            <output aria-live="off">0:00 / 0:00</output>
        </div>
        <p class="preview-error" hidden>Не удалось воспроизвести видео.</p>
    </div>"""

@app.get("/lesson/{lesson_id}")
def lesson(r:Request,lesson_id:int):
    with db() as c:
        u=require(r,c,["student"]); active,done=next_lesson(c,u["id"])
        l=allowed_lesson(c,u,lesson_id)
        if l["youtube"]:
            y=esc(l["youtube"])
            media=f'<details class="full-video" data-youtube><summary class="button">Смотреть видео <span aria-hidden="true">▶</span></summary><div class="video-content"><iframe title="Полный видеоурок" data-src="https://www.youtube-nocookie.com/embed/{y}" allow="encrypted-media; picture-in-picture; fullscreen" allowfullscreen></iframe><a href="https://www.youtube.com/watch?v={y}" target="_blank" rel="noopener noreferrer">Открыть на YouTube ↗</a></div></details>'
        else:
            media='<div class="empty">Тренер ещё не добавил полный видеоурок.</div>'
        subs=c.execute("SELECT * FROM submissions WHERE student=? AND lesson=? ORDER BY id DESC",(u["id"],lesson_id)).fetchall()
        history=''.join(f'<div class="submission"><b>{ {"approved":"Принято · +1 балл","revision":"На доработку","pending":"На проверке"}[s["status"]] }</b><p>{esc(s["feedback"])}</p><a href="/video/{s["id"]}">Моё видео</a></div>' for s in subs)
        allow=lesson_id==active and l["youtube"] and not any(s["status"]=="pending" for s in subs)
        upload=f'<form method="post" enctype="multipart/form-data" action="/lesson/{lesson_id}/submit">{field(u)}<label>Видео задания (MP4, MOV, WebM; до 100 МБ)<input type="file" name="video" accept="video/mp4,video/quicktime,video/webm" required></label><button>Отправить тренеру</button></form>' if allow else ''
        points='<span class="point-award awarded">✓ +1 балл получен</span>' if lesson_id in done else '<span class="point-award">+1 балл после сдачи</span>'
        summary=f'<section class="lesson-fact"><h3>О чём урок</h3><p>{esc(l["summary"])}</p></section>' if l["summary"] else ''
        essence=f'<section class="lesson-fact essence"><h3>Главная суть</h3><p>{esc(l["essence"])}</p></section>' if l["essence"] else ''
        return page(l["title"],f'<a class="back-link" href="/">← Мой путь</a><div class="lesson-heading"><div><div class="eyebrow">МОДУЛЬ {(lesson_id-1)//7+1} / УРОК {(lesson_id-1)%7+1}</div><h1>{esc(l["title"])}</h1></div>{points}</div><section class="panel lesson-overview"><div class="lesson-intro"><div class="preview-block"><h2>Урок за минуту</h2>{preview_player(l)}</div><div class="lesson-copy">{summary}{essence}</div></div></section><section class="panel media full-lesson"><h2>Полный урок</h2>{media}</section><section class="panel"><h2>Задание</h2><p>{esc(l["task"] or "Задание пока не добавлено.")}</p>{upload}{history}</section>',u,lesson_player=True)

@app.get("/lesson/{lesson_id}/preview")
def lesson_preview(r:Request,lesson_id:int):
    with db() as c:
        u=require(r,c)
        l=allowed_lesson(c,u,lesson_id)
        if not l["preview"] or not (PREVIEWS/l["preview"]).is_file(): raise HTTPException(404)
        return FileResponse(PREVIEWS/l["preview"],media_type="video/mp4",headers={"Content-Disposition":"inline"})

@app.post("/lesson/{lesson_id}/submit")
def submit(r:Request,lesson_id:int,csrf_token:str=Form(),video:UploadFile=File()):
    with db() as c:
        u=require(r,c,["student"]);csrf(u,csrf_token)
        active,_=next_lesson(c,u["id"])
        if active!=lesson_id or not c.execute("SELECT 1 FROM lessons WHERE id=? AND youtube!=''",(lesson_id,)).fetchone(): raise HTTPException(403)
        if c.execute("SELECT 1 FROM submissions WHERE student=? AND lesson=? AND status='pending'",(u["id"],lesson_id)).fetchone(): raise HTTPException(409)
        suffix=Path(video.filename or "").suffix.lower()
        mime={".mp4":"video/mp4",".mov":"video/quicktime",".webm":"video/webm"}.get(suffix)
        head=video.file.read(32);video.file.seek(0)
        if not mime or (suffix==".webm" and not head.startswith(b"\x1a\x45\xdf\xa3")) or (suffix in (".mp4",".mov") and head[4:8]!=b"ftyp"): raise HTTPException(415,"Поддерживаются MP4, MOV и WebM.")
        filename=uuid.uuid4().hex+suffix;path=UPLOADS/filename
        try:
            with path.open("xb") as f:
                total=0
                while chunk:=video.file.read(1024*1024):
                    total+=len(chunk)
                    if total>LIMIT: raise HTTPException(413,"Максимум 100 МБ.")
                    f.write(chunk)
            c.execute("INSERT INTO submissions(student,lesson,file,mime,created) VALUES(?,?,?,?,?)",(u["id"],lesson_id,filename,mime,now()))
            c.commit()
        except Exception:
            path.unlink(missing_ok=True)
            raise
    return RedirectResponse(f"/lesson/{lesson_id}",303)

def permitted(c,u,s):
    if u["role"]=="owner" or s["student"]==u["id"]: return True
    return u["role"]=="coach" and c.execute("SELECT 1 FROM users WHERE id=? AND coach_id=?",(s["student"],u["id"])).fetchone()

@app.get("/video/{sid}")
def video(r:Request,sid:int):
    with db() as c:
        u=require(r,c);s=c.execute("SELECT * FROM submissions WHERE id=?",(sid,)).fetchone()
        if not s or not permitted(c,u,s): raise HTTPException(404)
        return FileResponse(UPLOADS/s["file"],media_type=s["mime"],headers={"Content-Disposition":"inline"})

def youtube_id(url):
    if not url.strip(): return ""
    if re.fullmatch(r"[A-Za-z0-9_-]{11}",url.strip()):return url.strip()
    p=urlparse(url.strip())
    if p.scheme!="https":raise HTTPException(400,"Нужна ссылка YouTube.")
    host=p.hostname
    v=p.path.strip("/").split("/")[-1] if host=="youtu.be" or (host in ("youtube.com","www.youtube.com","m.youtube.com") and p.path.startswith(("/shorts/","/embed/"))) else parse_qs(p.query).get("v",[""])[0] if host in ("youtube.com","www.youtube.com","m.youtube.com") else ""
    if not re.fullmatch(r"[A-Za-z0-9_-]{11}",v): raise HTTPException(400,"Неверная ссылка YouTube.")
    return v

def coach(c,u):
    owner=u["role"]=="owner"
    users=c.execute("SELECT * FROM users WHERE role='student' AND (? OR coach_id=?) ORDER BY name",(int(owner),u["id"])).fetchall()
    queue=c.execute("SELECT s.*,u.name,l.title FROM submissions s JOIN users u ON s.student=u.id JOIN lessons l ON l.id=s.lesson WHERE s.status='pending' AND (? OR u.coach_id=?) ORDER BY s.created",(int(owner),u["id"])).fetchall()
    cards=''.join(f'<section class="panel"><h3>{esc(s["name"])} · {esc(s["title"])}</h3><video controls preload="metadata" src="/video/{s["id"]}"></video><form method="post" action="/review/{s["id"]}">{field(u)}<label>Обратная связь<textarea name="feedback" maxlength="4000"></textarea></label><div class="actions"><button name="decision" value="approved">Принять</button><button class="quiet" name="decision" value="revision">На доработку</button></div></form></section>' for s in queue)
    roster=''.join(f'<div class="student-row"><div><b>{esc(s["name"])}</b><small>Индекс: {len(next_lesson(c,s["id"])[1])} баллов · из 49</small></div><form action="/ntrp/{s["id"]}" method="post">{field(u)}<input aria-label="NTRP" name="rating" value="{esc(s["ntrp"])}" placeholder="NTRP" maxlength="8"><button class="quiet">Сохранить</button></form></div>' for s in users)
    admin='<a class="button" href="/admin">Управление уроками и доступом →</a>' if owner else ''
    return page("Кабинет тренера",f'<div class="eyebrow">{"ВЛАДЕЛЕЦ" if owner else "ТРЕНЕР"}</div><h1>Кабинет тренера</h1>{admin}<h2>На проверке · {len(queue)}</h2>{cards or "<p>Новых заданий нет.</p>"}<h2>Ученики · {len(users)}</h2><section class="panel">{roster or "Пока нет учеников."}</section>',u)

@app.post("/review/{sid}")
def review(r:Request,sid:int,csrf_token:str=Form(),decision:str=Form(),feedback:str=Form("")):
    with db() as c:
        u=require(r,c,["owner","coach"]);csrf(u,csrf_token)
        s=c.execute("SELECT * FROM submissions WHERE id=?",(sid,)).fetchone()
        if not s or not permitted(c,u,s): raise HTTPException(404)
        if decision not in ("approved","revision") or len(feedback)>4000 or (decision=="revision" and not feedback.strip()):raise HTTPException(400,"Для доработки нужна обратная связь.")
        if not c.execute("UPDATE submissions SET status=?,feedback=? WHERE id=? AND status='pending'",(decision,feedback,sid)).rowcount:raise HTTPException(409)
    return redirect()

@app.post("/ntrp/{uid}")
def rating(r:Request,uid:int,csrf_token:str=Form(),rating:str=Form("")):
    with db() as c:
        u=require(r,c,["owner","coach"]);csrf(u,csrf_token)
        if rating and rating not in [f"{i/2:.1f}" for i in range(2,15)]: raise HTTPException(400,"NTRP: 1.0–7.0 с шагом 0.5.")
        if not c.execute("UPDATE users SET ntrp=? WHERE id=? AND role='student' AND (? OR coach_id=?)",(rating,uid,int(u["role"]=="owner"),u["id"])).rowcount:raise HTTPException(404)
    return redirect()

@app.get("/admin")
def admin(r:Request):
    with db() as c:
        u=require(r,c,["owner"])
        coaches=''.join(f'<option value="{x["id"]}">{esc(x["name"])}</option>' for x in c.execute("SELECT * FROM users WHERE role='coach'"))
        enroll=f'<form action="/admin/users" method="post">{field(u)}<label>Роль<select name="role"><option value="student">Ученик</option><option value="coach">Тренер</option></select></label><label>Имя<input name="name" required></label><label>Почта<input type="email" name="email" required></label><label>Начальный пароль (12+ символов)<input type="password" name="password" minlength="12" maxlength="128" required></label><label>Тренер<select name="coach_id"><option value="0">Владелец</option>{coaches}</select></label><button>Создать аккаунт</button></form>'
        lessons="".join(admin_lesson(u,l) for l in c.execute("SELECT * FROM lessons ORDER BY id"))
        return page("Управление",f'<a href="/">← Кабинет</a><h1>Управление</h1><section class="panel"><h2>Новый аккаунт</h2>{enroll}</section><section class="panel"><h2>Учебная программа · 49 уроков</h2>{lessons}</section>',u)

def admin_lesson(u,l):
    lid=l["id"]
    preview=f'<video class="admin-preview" controls playsinline preload="metadata" src="/lesson/{lid}/preview"></video>' if l["preview"] else '<p>Минутное видео не добавлено.</p>'
    remove=f'<form action="/admin/lesson/{lid}/preview/delete" method="post">{field(u)}<button class="quiet">Удалить кружок</button></form>' if l["preview"] else ''
    return f'<details><summary>Модуль {(lid-1)//7+1} · Урок {(lid-1)%7+1} — {esc(l["title"])}</summary><form action="/admin/lesson/{lid}" method="post">{field(u)}<label>Название<input name="title" value="{esc(l["title"])}" required maxlength="120"></label><label>О чём урок<textarea name="summary" maxlength="1500">{esc(l["summary"])}</textarea></label><label>Главная суть<textarea name="essence" maxlength="1500">{esc(l["essence"])}</textarea></label><label>Ссылка YouTube<input name="youtube" value="{esc(l["youtube"])}"></label><label>Задание<textarea name="task" maxlength="5000">{esc(l["task"])}</textarea></label><button>Сохранить урок</button></form><div class="preview-admin"><h3>Видеокружок</h3>{preview}<form action="/admin/lesson/{lid}/preview" method="post" enctype="multipart/form-data">{field(u)}<label>MP4 (H.264, до 90 сек. и 30 МБ)<input type="file" name="video" accept="video/mp4,.mp4" required></label><button>{"Заменить" if l["preview"] else "Загрузить"} кружок</button></form>{remove}</div></details>'

@app.post("/admin/users")
def enroll(r:Request,csrf_token:str=Form(),name:str=Form(),email:str=Form(),password:str=Form(),role:str=Form(),coach_id:int=Form(0)):
    with db() as c:
        u=require(r,c,["owner"]);csrf(u,csrf_token)
        if role not in ("coach","student"):raise HTTPException(400)
        add_user(c,email,name,password,role,coach_id or None if role=="student" else None)
    return RedirectResponse("/admin",303)

@app.post("/admin/lesson/{lid}")
def edit_lesson(r:Request,lid:int,csrf_token:str=Form(),title:str=Form(),youtube:str=Form(""),task:str=Form(""),summary:str=Form(""),essence:str=Form("")):
    with db() as c:
        u=require(r,c,["owner"]);csrf(u,csrf_token)
        if not 1<=lid<=49 or not title.strip() or len(title)>120 or len(task)>5000 or len(summary)>1500 or len(essence)>1500:raise HTTPException(400)
        c.execute("UPDATE lessons SET title=?,youtube=?,task=?,summary=?,essence=? WHERE id=?",(title.strip(),youtube_id(youtube),task.strip(),summary.strip(),essence.strip(),lid))
    return RedirectResponse("/admin",303)

def validate_preview(path):
    # ffprobe is a deployment dependency. Restrict inputs to MP4, local file protocols.
    try:
        result=subprocess.run(["ffprobe","-v","error","-protocol_whitelist","file,pipe","-f","mov","-show_entries","format=duration:stream=codec_type,codec_name","-of","json",str(path)],capture_output=True,text=True,timeout=15,check=True)
        metadata=json.loads(result.stdout)
        duration=float(metadata["format"]["duration"])
        codecs=metadata.get("streams",[])
        if not 0<duration<=PREVIEW_MAX_SECONDS or not any(s.get("codec_type")=="video" and s.get("codec_name")=="h264" for s in codecs) or any(s.get("codec_type")=="audio" and s.get("codec_name")!="aac" for s in codecs):
            raise ValueError
    except FileNotFoundError:
        raise HTTPException(503,"На сервере не установлен ffprobe.")
    except (subprocess.SubprocessError,ValueError,KeyError,TypeError):
        raise HTTPException(415,"Нужно видео MP4 (H.264, звук AAC), не больше 90 секунд.")

@app.post("/admin/lesson/{lid}/preview")
def upload_preview(r:Request,lid:int,csrf_token:str=Form(),video:UploadFile=File()):
    with db() as c:
        u=require(r,c,["owner"]);csrf(u,csrf_token)
        allowed_lesson(c,u,lid)
    head=video.file.read(32);video.file.seek(0)
    if Path(video.filename or "").suffix.lower()!=".mp4" or head[4:8]!=b"ftyp":
        raise HTTPException(415,"Выберите MP4-видео.")
    filename=uuid.uuid4().hex+".mp4"
    path=PREVIEWS/filename
    try:
        with path.open("xb") as f:
            total=0
            while chunk:=video.file.read(1024*1024):
                total+=len(chunk)
                if total>PREVIEW_LIMIT: raise HTTPException(413,"Максимум 30 МБ.")
                f.write(chunk)
        validate_preview(path)
        with db() as c:
            c.execute("BEGIN IMMEDIATE")
            u=require(r,c,["owner"]);csrf(u,csrf_token)
            old=allowed_lesson(c,u,lid)["preview"]
            c.execute("UPDATE lessons SET preview=? WHERE id=?",(filename,lid))
    except Exception:
        path.unlink(missing_ok=True)
        raise
    if old: (PREVIEWS/old).unlink(missing_ok=True)
    return RedirectResponse("/admin",303)

@app.post("/admin/lesson/{lid}/preview/delete")
def delete_preview(r:Request,lid:int,csrf_token:str=Form()):
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        u=require(r,c,["owner"]);csrf(u,csrf_token)
        old=allowed_lesson(c,u,lid)["preview"]
        c.execute("UPDATE lessons SET preview='' WHERE id=?",(lid,))
    if old: (PREVIEWS/old).unlink(missing_ok=True)
    return RedirectResponse("/admin",303)

@app.post("/activity")
def activity(r:Request,csrf_token:str=Form()):
    with db() as c:
        u=require(r,c,["student"]);csrf(u,csrf_token)
        t=now(); elapsed=t-u["last_heartbeat"]
        if elapsed>=20:c.execute("UPDATE users SET active_seconds=active_seconds+?,last_heartbeat=? WHERE id=?",(min(elapsed,30) if elapsed<=65 else 0,t,u["id"]))
    return JSONResponse({"ok":True})

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("action",choices=["create-owner"]);parser.add_argument("email");parser.add_argument("name")
    args=parser.parse_args()
    with db() as c:
        if c.execute("SELECT 1 FROM users WHERE role='owner'").fetchone(): raise SystemExit("Owner already exists.")
        password=getpass("Password (12+): ")
        if password!=getpass("Repeat password: "):raise SystemExit("Passwords differ.")
        add_user(c,args.email,args.name,password,"owner")
