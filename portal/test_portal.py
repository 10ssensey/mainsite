"""Isolated end-to-end smoke test, never touches the production database."""
import os
import re
import tempfile
from pathlib import Path
from unittest import TestCase, main

temp = tempfile.TemporaryDirectory()
os.environ["TENSSENSE_DATA"] = temp.name
os.environ["TENSSENSE_INSECURE_LOCAL"] = "1"
from fastapi.testclient import TestClient
from app import app, db, add_user

def token(client, path="/"):
    return re.search(r'name="csrf_token" value="([^"]+)"', client.get(path).text)[1]

class PortalTest(TestCase):
    def test_flow(self):
        with db() as c:
            add_user(c,"owner@example.com","Owner","test-password-123","owner")
        owner=TestClient(app)
        assert owner.post("/login",data={"email":"owner@example.com","password":"test-password-123"}).status_code==200
        for email,role in [("coach@example.com","coach"),("student@example.com","student"),("other@example.com","student")]:
            with db() as c:
                coach=c.execute("SELECT id FROM users WHERE role='coach'").fetchone()
                assert owner.post("/admin/users",data={"csrf_token":token(owner,"/admin"),"email":email,"name":role,"password":"test-password-123","role":role,"coach_id":coach[0] if coach and email=="student@example.com" else 0}).status_code==200
        for lesson in (1,2):
            assert owner.post(f"/admin/lesson/{lesson}",data={"csrf_token":token(owner,"/admin"),"title":"Test lesson","youtube":"dQw4w9WgXcQ","task":"Test"}).status_code==200
        student,coach,other=[TestClient(app) for _ in range(3)]
        for cl,email in [(student,"student@example.com"),(coach,"coach@example.com"),(other,"other@example.com")]:
            assert cl.post("/login",data={"email":email,"password":"test-password-123"}).status_code==200
        assert student.get("/lesson/2").status_code==403
        assert student.post("/lesson/1/submit",data={"csrf_token":"bad"},files={"video":("test.mp4",b"0000ftyp"+b"0"*32,"video/mp4")}).status_code==403
        assert student.post("/lesson/1/submit",data={"csrf_token":token(student,"/lesson/1")},files={"video":("test.mp4",b"0000ftyp"+b"0"*32,"video/mp4")}).status_code==200
        assert other.get("/video/1").status_code==404
        assert coach.get("/video/1").status_code==200
        assert student.get("/lesson/2").status_code==403
        assert coach.post("/review/1",data={"csrf_token":token(coach),"decision":"approved","feedback":"OK"}).status_code==200
        assert student.get("/lesson/2").status_code==200
        assert other.get("/lesson/2").status_code==403
        assert student.get("/admin").status_code==403
        assert student.post("/logout",data={"csrf_token":token(student)}).status_code==200
        assert "ЛИЧНЫЙ КАБИНЕТ" in student.get("/").text
if __name__=="__main__":main()
