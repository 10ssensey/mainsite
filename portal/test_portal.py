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
from app import app, db, add_user, PREVIEWS, UPLOADS, init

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
        for lesson in (1,2,3,4):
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
        # No Telegram configured until the trainer provides a real profile.
        assert student.post("/lesson/1/submit",data={"csrf_token":token(student,"/lesson/1")}).status_code==409
        assert coach.post("/telegram",data={"csrf_token":token(coach),"telegram":"https://example.org/bad"}).status_code==400
        assert coach.post("/telegram",data={"csrf_token":token(coach),"telegram":"https://t.me/test_trainer"}).status_code==200
        assert owner.post("/telegram",data={"csrf_token":token(owner),"telegram":"@demo_owner"}).status_code==200
        student_view=student.get("/lesson/1").text
        assert 'href="https://t.me/test_trainer"' in student_view
        assert 'Отправить видео тренеру' in student_view and 'Я отправил видео' in student_view
        assert 'type="file"' not in student_view
        assert 'href="https://t.me/demo_owner"' in other.get("/lesson/1").text
        dashboard=student.get("/").text
        assert '<strong class="skill-index">0</strong>' in dashboard and '0 из 3' in dashboard
        assert dashboard.count('class="quest-tile ')==3 and '49 уроков' not in dashboard and 'из 49' not in dashboard
        assert student.post("/lesson/1/submit",data={"csrf_token":"bad"}).status_code==403
        assert student.post("/lesson/1/submit",data={"csrf_token":token(student,"/lesson/1")},files={"video":("test.mp4",media,"video/mp4")}).status_code==415
        assert student.post("/lesson/1/submit",data={"csrf_token":token(student,"/lesson/1")}).status_code==200
        assert "Шаг на проверке" in student.get("/").text
        assert "проверь фактическое видео" in coach.get("/").text.lower()
        assert not list(UPLOADS.iterdir())
        assert other.get("/video/1").status_code==404
        assert coach.get("/video/1").status_code==404
        assert student.get("/lesson/2").status_code==403
        assert student.post("/lesson/1/submit",data={"csrf_token":token(student,"/lesson/1")}).status_code==409
        assert coach.post("/review/1",data={"csrf_token":token(coach),"decision":"revision","feedback":"Again"}).status_code==200
        assert '<strong class="skill-index">0</strong>' in student.get("/").text
        assert student.post("/lesson/1/submit",data={"csrf_token":token(student,"/lesson/1")}).status_code==200
        assert coach.post("/review/2",data={"csrf_token":token(coach),"decision":"approved","feedback":"OK"}).status_code==200
        assert '<strong class="skill-index">1</strong>' in student.get("/").text and "1 из 3" in student.get("/").text
        assert "+1 балл получен" in student.get("/lesson/1").text
        assert coach.post("/review/2",data={"csrf_token":token(coach),"decision":"approved","feedback":"OK"}).status_code==409
        assert '<strong class="skill-index">1</strong>' in student.get("/").text
        assert student.get("/lesson/2/preview").status_code==200
        assert owner.post("/admin/lesson/2/preview/delete",data={"csrf_token":token(owner,"/admin")}).status_code==200
        assert student.get("/lesson/2/preview").status_code==404
        assert len(list(PREVIEWS.iterdir()))==1
        assert student.get("/lesson/2").status_code==200
        for lesson_id,sid,expected in ((2,3,"2 из 3"),(3,4,"0 из 3")):
            assert student.post(f"/lesson/{lesson_id}/submit",data={"csrf_token":token(student,f"/lesson/{lesson_id}")}).status_code==200
            assert coach.post(f"/review/{sid}",data={"csrf_token":token(coach),"decision":"approved","feedback":"OK"}).status_code==200
            assert expected in student.get("/").text
        dashboard=student.get("/").text
        assert '<strong class="skill-index">3</strong>' in dashboard
        assert "Три шага сделаны" in dashboard and 'href="/lesson/4"' in dashboard and dashboard.count('class="quest-tile ')==3
        assert student.get("/lesson/5").status_code==403
        assert owner.post("/admin/lesson/new",data={"csrf_token":token(owner,"/admin"),"title":"Future lesson"}).status_code==200
        with db() as c:
            assert c.execute("SELECT title FROM lessons WHERE id=50").fetchone()["title"]=="Future lesson"
            assert c.execute("SELECT COUNT(*) FROM submissions WHERE source='telegram'").fetchone()[0]==4
        init()
        with db() as c:
            assert c.execute("SELECT title FROM lessons WHERE id=50").fetchone()["title"]=="Future lesson"
        # Complete the rest of the initial course in the isolated test database.
        # The same account must now continue into step 50 without a course ceiling.
        with db() as c:
            uid=c.execute("SELECT id FROM users WHERE email='student@example.com'").fetchone()[0]
            c.executemany("INSERT INTO submissions(student,lesson,file,mime,status,created,source) VALUES(?,?,?,'','approved',0,'telegram')",[(uid,i,f"seed-telegram-{i}") for i in range(4,50)])
        assert owner.post("/admin/lesson/50",data={"csrf_token":token(owner,"/admin"),"title":"Future lesson","youtube":"dQw4w9WgXcQ"}).status_code==200
        assert '<strong class="skill-index">49</strong>' in student.get("/").text
        assert 'href="/lesson/50"' in student.get("/").text
        assert student.get("/lesson/50").status_code==200
        assert student.post("/lesson/50/submit",data={"csrf_token":token(student,"/lesson/50")}).status_code==200
        with db() as c:
            sid=c.execute("SELECT id FROM submissions WHERE student=? AND lesson=50",(uid,)).fetchone()[0]
        assert coach.post(f"/review/{sid}",data={"csrf_token":token(coach),"decision":"approved","feedback":"OK"}).status_code==200
        assert '<strong class="skill-index">50</strong>' in student.get("/").text
        assert other.get("/lesson/2").status_code==403
        assert student.get("/admin").status_code==403
        assert student.post("/logout",data={"csrf_token":token(student)}).status_code==200
        assert "ЛИЧНЫЙ КАБИНЕТ" in student.get("/").text
if __name__=="__main__":main()
