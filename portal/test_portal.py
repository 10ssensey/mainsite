"""Isolated end-to-end smoke test, never touches the production database."""
import os
import re
import tempfile
import subprocess
import sqlite3
from pathlib import Path
from unittest import TestCase, main

temp = tempfile.TemporaryDirectory()
os.environ["TENSSENSE_DATA"] = temp.name
os.environ["TENSSENSE_INSECURE_LOCAL"] = "1"
# Exercise the schema migration from the previous release.
with sqlite3.connect(Path(temp.name) / "portal.sqlite3") as c:
    c.execute("CREATE TABLE lessons(id INTEGER PRIMARY KEY, title TEXT NOT NULL, youtube TEXT DEFAULT '', task TEXT DEFAULT '')")
    c.execute("INSERT INTO lessons VALUES(1,'Old title','','')")
from fastapi.testclient import TestClient
from app import app, db, add_user, PREVIEWS

def token(client, path="/"):
    return re.search(r'name="csrf_token" value="([^"]+)"', client.get(path).text)[1]

class PortalTest(TestCase):
    def test_flow(self):
        with db() as c:
            assert c.execute("SELECT title,summary,essence,preview FROM lessons WHERE id=1").fetchone()["title"]=="Old title"
            add_user(c,"owner@example.com","Owner","test-password-123","owner")
        owner=TestClient(app)
        assert owner.post("/login",data={"email":"owner@example.com","password":"test-password-123"}).status_code==200
        for email,role in [("coach@example.com","coach"),("student@example.com","student"),("other@example.com","student")]:
            with db() as c:
                coach=c.execute("SELECT id FROM users WHERE role='coach'").fetchone()
                assert owner.post("/admin/users",data={"csrf_token":token(owner,"/admin"),"email":email,"name":role,"password":"test-password-123","role":role,"coach_id":coach[0] if coach and email=="student@example.com" else 0}).status_code==200
        for lesson in (1,2):
            assert owner.post(f"/admin/lesson/{lesson}",data={"csrf_token":token(owner,"/admin"),"title":"Test lesson","youtube":"dQw4w9WgXcQ","task":"Test","summary":"Test summary","essence":"Test core"}).status_code==200
        fixture=Path(temp.name)/"fixture.mp4"
        subprocess.run(["ffmpeg","-v","error","-f","lavfi","-i","color=c=green:s=128x128:r=12","-t","1","-an","-c:v","libx264","-pix_fmt","yuv420p","-movflags","+faststart",str(fixture)],check=True)
        media=fixture.read_bytes()
        for lesson in (1,2):
            assert owner.post(f"/admin/lesson/{lesson}/preview",data={"csrf_token":token(owner,"/admin")},files={"video":("circle.mp4",media,"video/mp4")}).status_code==200
        assert len(list(PREVIEWS.iterdir()))==2
        assert owner.post("/admin/lesson/1/preview",data={"csrf_token":token(owner,"/admin")},files={"video":("circle.mp4",media,"video/mp4")}).status_code==200
        assert len(list(PREVIEWS.iterdir()))==2
        assert owner.post("/admin/lesson/1/preview",data={"csrf_token":token(owner,"/admin")},files={"video":("bad.mp4",b"0000ftyp"+b"0"*32,"video/mp4")}).status_code==415
        assert len(list(PREVIEWS.iterdir()))==2
        student,coach,other=[TestClient(app) for _ in range(3)]
        for cl,email in [(student,"student@example.com"),(coach,"coach@example.com"),(other,"other@example.com")]:
            assert cl.post("/login",data={"email":email,"password":"test-password-123"}).status_code==200
        assert student.get("/lesson/2").status_code==403
        view=student.get("/lesson/1").text
        assert "Test summary" in view and "Test core" in view and "Смотреть видео" in view and "Урок за минуту" in view
        assert 'data-src="https://www.youtube-nocookie.com/embed/' in view and '<iframe title="Полный видеоурок" src=' not in view
        assert student.get("/lesson/1/preview").content==media
        assert student.get("/lesson/1/preview",headers={"Range":"bytes=0-9"}).status_code==206
        assert student.get("/lesson/2/preview").status_code==403
        assert TestClient(app).get("/lesson/1/preview",follow_redirects=False).status_code==303
        assert student.post("/admin/lesson/1/preview",data={"csrf_token":token(student)},files={"video":("circle.mp4",media,"video/mp4")}).status_code==403
        assert '<strong class="skill-index">0<em>' in student.get("/").text
        assert student.post("/lesson/1/submit",data={"csrf_token":"bad"},files={"video":("test.mp4",b"0000ftyp"+b"0"*32,"video/mp4")}).status_code==403
        assert student.post("/lesson/1/submit",data={"csrf_token":token(student,"/lesson/1")},files={"video":("test.mp4",b"0000ftyp"+b"0"*32,"video/mp4")}).status_code==200
        assert other.get("/video/1").status_code==404
        assert coach.get("/video/1").status_code==200
        assert student.get("/lesson/2").status_code==403
        assert coach.post("/review/1",data={"csrf_token":token(coach),"decision":"revision","feedback":"Again"}).status_code==200
        assert '<strong class="skill-index">0<em>' in student.get("/").text
        assert student.post("/lesson/1/submit",data={"csrf_token":token(student,"/lesson/1")},files={"video":("test.mp4",b"0000ftyp"+b"0"*32,"video/mp4")}).status_code==200
        assert coach.post("/review/2",data={"csrf_token":token(coach),"decision":"approved","feedback":"OK"}).status_code==200
        assert '<strong class="skill-index">1<em>' in student.get("/").text
        assert "+1 балл получен" in student.get("/lesson/1").text
        assert coach.post("/review/2",data={"csrf_token":token(coach),"decision":"approved","feedback":"OK"}).status_code==409
        assert '<strong class="skill-index">1<em>' in student.get("/").text
        assert student.get("/lesson/2/preview").status_code==200
        assert owner.post("/admin/lesson/2/preview/delete",data={"csrf_token":token(owner,"/admin")}).status_code==200
        assert student.get("/lesson/2/preview").status_code==404
        assert len(list(PREVIEWS.iterdir()))==1
        assert student.get("/lesson/2").status_code==200
        assert other.get("/lesson/2").status_code==403
        assert student.get("/admin").status_code==403
        assert student.post("/logout",data={"csrf_token":token(student)}).status_code==200
        assert "ЛИЧНЫЙ КАБИНЕТ" in student.get("/").text
if __name__=="__main__":main()
