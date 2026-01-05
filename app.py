#!/usr/bin/env python3

from flask import Flask, request, jsonify, make_response
from flask_cors import CORS
from functools import wraps
import pyodbc
import jwt
import bcrypt
import json
from datetime import datetime, timedelta

# ================= CONFIG =================
JWT_SECRET = "dev-secret-key-change-in-production"

# ================= APP =================
app = Flask(__name__)
app.config["SECRET_KEY"] = JWT_SECRET

# CORS Configuration - Permissive for development
CORS(
    app,
    resources={r"/*": {
        "origins": "*",  # Allow all origins in development
        "methods": ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        "allow_headers": ["Content-Type", "Authorization"],
        "expose_headers": ["Content-Type", "Authorization"],
        "supports_credentials": True,
        "max_age": 3600
    }}
)

# ================= PREFLIGHT =================
@app.before_request
def handle_preflight():
    if request.method == "OPTIONS":
        response = make_response("", 200)
        response.headers["Access-Control-Allow-Origin"] = request.headers.get("Origin", "*")
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
        response.headers["Access-Control-Allow-Credentials"] = "true"
        return response

# Add CORS headers to all responses
@app.after_request
def after_request(response):
    origin = request.headers.get("Origin", "*")
    response.headers["Access-Control-Allow-Origin"] = origin
    response.headers["Access-Control-Allow-Credentials"] = "true"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    return response

# ================= DB =================
def db():
    try:
        return pyodbc.connect(
            "DRIVER={ODBC Driver 17 for SQL Server};"
            "SERVER=localhost;"
            "DATABASE=ResumeBuilderDB;"
            "UID=sa;"
            "PWD=12345678;"
            "TrustServerCertificate=yes;"
        )
    except Exception as e:
        print(f"❌ Database connection error: {e}")
        raise

# ================= AUTH DECORATOR =================
def token_required(roles=None):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if request.method == "OPTIONS":
                return f(*args, **kwargs)

            auth = request.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                return jsonify(error="Unauthorized - No token provided"), 401

            try:
                token = auth.replace("Bearer ", "")
                data = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
                
                if roles and data.get("role") not in roles:
                    return jsonify(error="Forbidden - Insufficient permissions"), 403
                
                request.user = data
            except jwt.ExpiredSignatureError:
                return jsonify(error="Token expired"), 401
            except jwt.InvalidTokenError:
                return jsonify(error="Invalid token"), 401
            except Exception as e:
                print(f"Token validation error: {e}")
                return jsonify(error="Authentication failed"), 401

            return f(*args, **kwargs)
        return wrapper
    return decorator

# ================= AUTH ROUTES =================
@app.route("/auth/register", methods=["POST"])
def register():
    try:
        data = request.get_json()
        
        if not data:
            return jsonify(error="No data provided"), 400
        
        required_fields = ["fullName", "email", "password", "role"]
        for field in required_fields:
            if field not in data:
                return jsonify(error=f"Missing required field: {field}"), 400
        
        conn = db()
        cur = conn.cursor()

        # Check if user already exists
        cur.execute("SELECT 1 FROM Users WHERE Email=?", data["email"])
        if cur.fetchone():
            conn.close()
            return jsonify(error="Email already registered"), 409

        # Hash password
        hashed = bcrypt.hashpw(data["password"].encode(), bcrypt.gensalt())

        # Insert new user
        cur.execute("""
            INSERT INTO Users (FullName, Email, Phone, Role, PasswordHash, IsActive, CreatedDate)
            VALUES (?, ?, ?, ?, ?, 1, GETDATE())
        """, (
            data["fullName"],
            data["email"],
            data.get("phone", ""),
            data["role"],
            hashed.decode()
        ))

        conn.commit()

        # Get the newly created user
        cur.execute("SELECT UserId, Role FROM Users WHERE Email=?", data["email"])
        user = cur.fetchone()
        conn.close()

        if not user:
            return jsonify(error="User creation failed"), 500

        # Generate JWT token
        token = jwt.encode({
            "uid": user.UserId,
            "role": user.Role,
            "exp": datetime.utcnow() + timedelta(days=7)
        }, JWT_SECRET, algorithm="HS256")

        print(f"✅ User registered: {data['email']} as {user.Role}")
        return jsonify(success=True, token=token, role=user.Role), 201

    except Exception as e:
        print(f"❌ Registration error: {e}")
        return jsonify(error=f"Registration failed: {str(e)}"), 500


@app.route("/auth/login", methods=["POST"])
def login():
    try:
        data = request.get_json()
        
        if not data or "email" not in data or "password" not in data:
            return jsonify(error="Email and password required"), 400
        
        conn = db()
        cur = conn.cursor()

        cur.execute(
            "SELECT UserId, PasswordHash, Role, FullName FROM Users WHERE Email=? AND IsActive=1",
            data["email"]
        )
        user = cur.fetchone()
        conn.close()

        if not user:
            return jsonify(error="Invalid credentials"), 401
        
        if not bcrypt.checkpw(data["password"].encode(), user.PasswordHash.encode()):
            return jsonify(error="Invalid credentials"), 401

        # Generate JWT token
        token = jwt.encode({
            "uid": user.UserId,
            "role": user.Role,
            "name": user.FullName,
            "exp": datetime.utcnow() + timedelta(days=7)
        }, JWT_SECRET, algorithm="HS256")

        print(f"✅ User logged in: {data['email']} as {user.Role}")
        return jsonify(success=True, token=token, role=user.Role), 200

    except Exception as e:
        print(f"❌ Login error: {e}")
        return jsonify(error="Login failed"), 500


# ================= USER ROUTES =================
@app.route("/users", methods=["GET"])
@token_required(["admin"])
def get_users():
    try:
        conn = db()
        cur = conn.cursor()

        cur.execute("""
            SELECT UserId, FullName, Email, Phone, Role, IsActive, CreatedDate
            FROM Users
            ORDER BY CreatedDate DESC
        """)

        users = [{
            "UserId": u.UserId,
            "FullName": u.FullName,
            "Email": u.Email,
            "Phone": u.Phone or "",
            "Role": u.Role,
            "IsActive": u.IsActive,
            "CreatedDate": str(u.CreatedDate)
        } for u in cur.fetchall()]

        conn.close()
        return jsonify(success=True, data=users), 200

    except Exception as e:
        print(f"❌ Get users error: {e}")
        return jsonify(error="Failed to fetch users"), 500


@app.route("/users/<int:uid>", methods=["PUT"])
@token_required(["admin"])
def update_user(uid):
    try:
        data = request.get_json()
        conn = db()
        cur = conn.cursor()

        cur.execute("""
            UPDATE Users 
            SET FullName=?, Email=?, Phone=?, Role=?, IsActive=?
            WHERE UserId=?
        """, (
            data["fullName"],
            data["email"],
            data.get("phone", ""),
            data["role"],
            data.get("isActive", True),
            uid
        ))

        conn.commit()
        conn.close()
        return jsonify(success=True), 200

    except Exception as e:
        print(f"❌ Update user error: {e}")
        return jsonify(error="Failed to update user"), 500


@app.route("/users/<int:uid>", methods=["DELETE"])
@token_required(["admin"])
def delete_user(uid):
    try:
        conn = db()
        cur = conn.cursor()
        
        cur.execute("UPDATE Users SET IsActive=0 WHERE UserId=?", uid)
        
        conn.commit()
        conn.close()
        return jsonify(success=True), 200

    except Exception as e:
        print(f"❌ Delete user error: {e}")
        return jsonify(error="Failed to delete user"), 500


# ================= RESUMES =================
@app.route("/resumes", methods=["GET"])
@token_required(["candidate", "admin"])
def get_resumes():
    try:
        conn = db()
        cur = conn.cursor()

        if request.user["role"] == "admin":
            cur.execute("""
                SELECT r.ResumeId, r.FullName, r.Email, r.Phone, 
                       r.ResumeData, r.CreatedDate, u.FullName as UserName, r.UserId
                FROM Resumes r
                JOIN Users u ON r.UserId = u.UserId
                WHERE r.IsDeleted=0
                ORDER BY r.CreatedDate DESC
            """)
            
            data = [{
                "ResumeId": r.ResumeId,
                "FullName": r.FullName,
                "Email": r.Email,
                "Phone": r.Phone or "",
                "ResumeData": r.ResumeData,
                "CreatedDate": str(r.CreatedDate),
                "UserName": r.UserName,
                "UserId": r.UserId
            } for r in cur.fetchall()]
        else:
            cur.execute("""
                SELECT ResumeId, FullName, Email, Phone, ResumeData, CreatedDate
                FROM Resumes 
                WHERE UserId=? AND IsDeleted=0
                ORDER BY CreatedDate DESC
            """, request.user["uid"])
            
            data = [{
                "ResumeId": r.ResumeId,
                "FullName": r.FullName,
                "Email": r.Email,
                "Phone": r.Phone or "",
                "ResumeData": r.ResumeData,
                "CreatedDate": str(r.CreatedDate)
            } for r in cur.fetchall()]

        conn.close()
        return jsonify(success=True, data=data), 200

    except Exception as e:
        print(f"❌ Get resumes error: {e}")
        return jsonify(error="Failed to fetch resumes"), 500


@app.route("/resumes", methods=["POST"])
@token_required(["candidate"])
def create_resume():
    try:
        data = request.get_json()
        conn = db()
        cur = conn.cursor()

        cur.execute("""
            INSERT INTO Resumes (UserId, FullName, Email, Phone, ResumeData, CreatedDate, IsDeleted)
            VALUES (?, ?, ?, ?, ?, GETDATE(), 0)
        """, (
            request.user["uid"],
            data["fullName"],
            data["email"],
            data.get("phone", ""),
            json.dumps(data.get("data", {}))
        ))

        conn.commit()
        conn.close()
        print(f"✅ Resume created by user {request.user['uid']}")
        return jsonify(success=True), 201

    except Exception as e:
        print(f"❌ Create resume error: {e}")
        return jsonify(error="Failed to create resume"), 500


@app.route("/resumes/<int:rid>", methods=["PUT"])
@token_required(["candidate"])
def update_resume(rid):
    try:
        data = request.get_json()
        conn = db()
        cur = conn.cursor()
        
        cur.execute("""
            UPDATE Resumes 
            SET FullName=?, Email=?, Phone=?, ResumeData=?
            WHERE ResumeId=? AND UserId=? AND IsDeleted=0
        """, (
            data["fullName"],
            data["email"],
            data.get("phone", ""),
            json.dumps(data.get("data", {})),
            rid,
            request.user["uid"]
        ))
        
        conn.commit()
        conn.close()
        return jsonify(success=True), 200

    except Exception as e:
        print(f"❌ Update resume error: {e}")
        return jsonify(error="Failed to update resume"), 500


@app.route("/resumes/<int:rid>", methods=["DELETE"])
@token_required(["candidate", "admin"])
def delete_resume(rid):
    try:
        conn = db()
        cur = conn.cursor()
        
        if request.user["role"] == "admin":
            cur.execute("UPDATE Resumes SET IsDeleted=1 WHERE ResumeId=?", rid)
        else:
            cur.execute(
                "UPDATE Resumes SET IsDeleted=1 WHERE ResumeId=? AND UserId=?",
                rid, request.user["uid"]
            )
        
        conn.commit()
        conn.close()
        return jsonify(success=True), 200

    except Exception as e:
        print(f"❌ Delete resume error: {e}")
        return jsonify(error="Failed to delete resume"), 500


# ================= JOBS =================
@app.route("/jobs", methods=["GET"])
@token_required()
def get_jobs():
    try:
        conn = db()
        cur = conn.cursor()

        if request.user["role"] == "recruiter":
            cur.execute("""
                SELECT j.JobId, j.Title, j.Company, j.Location, j.JobType, j.Salary,
                       j.Description, j.Requirements, j.PostedDate, j.Status, j.RecruiterId,
                       u.FullName as RecruiterName
                FROM Jobs j
                JOIN Users u ON j.RecruiterId = u.UserId
                WHERE j.RecruiterId=? AND j.IsDeleted=0
                ORDER BY j.PostedDate DESC
            """, request.user["uid"])
        elif request.user["role"] == "admin":
            cur.execute("""
                SELECT j.JobId, j.Title, j.Company, j.Location, j.JobType, j.Salary,
                       j.Description, j.Requirements, j.PostedDate, j.Status, j.RecruiterId,
                       u.FullName as RecruiterName
                FROM Jobs j
                JOIN Users u ON j.RecruiterId = u.UserId
                WHERE j.IsDeleted=0
                ORDER BY j.PostedDate DESC
            """)
        else:
            cur.execute("""
                SELECT j.JobId, j.Title, j.Company, j.Location, j.JobType, j.Salary,
                       j.Description, j.Requirements, j.PostedDate, j.Status
                FROM Jobs j
                WHERE j.IsDeleted=0 AND j.Status='active'
                ORDER BY j.PostedDate DESC
            """)

        jobs = []
        for j in cur.fetchall():
            job = {
                "JobId": j.JobId,
                "Title": j.Title,
                "Company": j.Company,
                "Location": j.Location,
                "JobType": j.JobType,
                "Salary": j.Salary or "",
                "Description": j.Description,
                "Requirements": j.Requirements or "",
                "PostedDate": str(j.PostedDate),
                "Status": j.Status if hasattr(j, 'Status') else 'active'
            }
            
            if hasattr(j, 'RecruiterName'):
                job["RecruiterName"] = j.RecruiterName
            if hasattr(j, 'RecruiterId'):
                job["RecruiterId"] = j.RecruiterId
            
            jobs.append(job)

        conn.close()
        return jsonify(success=True, data=jobs), 200

    except Exception as e:
        print(f"❌ Get jobs error: {e}")
        return jsonify(error="Failed to fetch jobs"), 500


@app.route("/jobs", methods=["POST"])
@token_required(["recruiter", "admin"])
def create_job():
    try:
        data = request.get_json()
        conn = db()
        cur = conn.cursor()

        cur.execute("""
            INSERT INTO Jobs (
                RecruiterId, Title, Company, Location,
                JobType, Salary, Description, Requirements, Status, PostedDate, IsDeleted
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, GETDATE(), 0)
        """, (
            request.user["uid"],
            data["title"],
            data["company"],
            data["location"],
            data["jobType"],
            data.get("salary", ""),
            data["description"],
            data.get("requirements", ""),
            data.get("status", "active")
        ))

        conn.commit()
        conn.close()
        print(f"✅ Job created by user {request.user['uid']}")
        return jsonify(success=True), 201

    except Exception as e:
        print(f"❌ Create job error: {e}")
        return jsonify(error="Failed to create job"), 500


@app.route("/jobs/<int:jid>", methods=["PUT"])
@token_required(["recruiter", "admin"])
def update_job(jid):
    try:
        data = request.get_json()
        conn = db()
        cur = conn.cursor()

        if request.user["role"] == "admin":
            cur.execute("""
                UPDATE Jobs SET
                    Title=?, Company=?, Location=?, JobType=?,
                    Salary=?, Description=?, Requirements=?, Status=?
                WHERE JobId=? AND IsDeleted=0
            """, (
                data["title"], data["company"], data["location"], data["jobType"],
                data.get("salary", ""), data["description"], data.get("requirements", ""),
                data.get("status", "active"), jid
            ))
        else:
            cur.execute("""
                UPDATE Jobs SET
                    Title=?, Company=?, Location=?, JobType=?,
                    Salary=?, Description=?, Requirements=?, Status=?
                WHERE JobId=? AND RecruiterId=? AND IsDeleted=0
            """, (
                data["title"], data["company"], data["location"], data["jobType"],
                data.get("salary", ""), data["description"], data.get("requirements", ""),
                data.get("status", "active"), jid, request.user["uid"]
            ))

        conn.commit()
        conn.close()
        return jsonify(success=True), 200

    except Exception as e:
        print(f"❌ Update job error: {e}")
        return jsonify(error="Failed to update job"), 500


@app.route("/jobs/<int:jid>", methods=["DELETE"])
@token_required(["recruiter", "admin"])
def delete_job(jid):
    try:
        conn = db()
        cur = conn.cursor()
        
        if request.user["role"] == "admin":
            cur.execute("UPDATE Jobs SET IsDeleted=1 WHERE JobId=?", jid)
        else:
            cur.execute(
                "UPDATE Jobs SET IsDeleted=1 WHERE JobId=? AND RecruiterId=?",
                jid, request.user["uid"]
            )
        
        conn.commit()
        conn.close()
        return jsonify(success=True), 200

    except Exception as e:
        print(f"❌ Delete job error: {e}")
        return jsonify(error="Failed to delete job"), 500


# ================= APPLICATIONS =================
@app.route("/applications", methods=["GET"])
@token_required()
def get_applications():
    try:
        conn = db()
        cur = conn.cursor()

        if request.user["role"] == "candidate":
            cur.execute("""
                SELECT a.ApplicationId, a.JobId, j.Title, a.Status, a.AppliedDate, a.ResumeId,
                       j.Company, j.Location
                FROM JobApplications a
                JOIN Jobs j ON a.JobId=j.JobId
                WHERE a.UserId=?
                ORDER BY a.AppliedDate DESC
            """, request.user["uid"])
            
            apps = [{
                "ApplicationId": a.ApplicationId,
                "JobId": a.JobId,
                "Title": a.Title,
                "Status": a.Status,
                "AppliedDate": str(a.AppliedDate),
                "ResumeId": a.ResumeId,
                "Company": a.Company,
                "Location": a.Location
            } for a in cur.fetchall()]
            
        elif request.user["role"] == "recruiter":
            cur.execute("""
                SELECT a.ApplicationId, a.JobId, j.Title, a.Status, a.AppliedDate,
                       u.FullName as ApplicantName, u.Email as ApplicantEmail,
                       a.ResumeId, a.UserId
                FROM JobApplications a
                JOIN Jobs j ON a.JobId=j.JobId
                JOIN Users u ON a.UserId=u.UserId
                WHERE j.RecruiterId=?
                ORDER BY a.AppliedDate DESC
            """, request.user["uid"])
            
            apps = [{
                "ApplicationId": a.ApplicationId,
                "JobId": a.JobId,
                "Title": a.Title,
                "Status": a.Status,
                "AppliedDate": str(a.AppliedDate),
                "ApplicantName": a.ApplicantName,
                "ApplicantEmail": a.ApplicantEmail,
                "ResumeId": a.ResumeId,
                "UserId": a.UserId
            } for a in cur.fetchall()]
            
        else:  # admin
            cur.execute("""
                SELECT a.ApplicationId, a.JobId, j.Title, a.Status, a.AppliedDate,
                       u.FullName as ApplicantName, u.Email as ApplicantEmail,
                       r.FullName as RecruiterName, a.ResumeId, a.UserId
                FROM JobApplications a
                JOIN Jobs j ON a.JobId=j.JobId
                JOIN Users u ON a.UserId=u.UserId
                JOIN Users r ON j.RecruiterId=r.UserId
                ORDER BY a.AppliedDate DESC
            """)
            
            apps = [{
                "ApplicationId": a.ApplicationId,
                "JobId": a.JobId,
                "Title": a.Title,
                "Status": a.Status,
                "AppliedDate": str(a.AppliedDate),
                "ApplicantName": a.ApplicantName,
                "ApplicantEmail": a.ApplicantEmail,
                "RecruiterName": a.RecruiterName,
                "ResumeId": a.ResumeId,
                "UserId": a.UserId
            } for a in cur.fetchall()]

        conn.close()
        return jsonify(success=True, data=apps), 200

    except Exception as e:
        print(f"❌ Get applications error: {e}")
        return jsonify(error="Failed to fetch applications"), 500


@app.route("/applications", methods=["POST"])
@token_required(["candidate"])
def apply_job():
    try:
        data = request.get_json()
        conn = db()
        cur = conn.cursor()

        cur.execute(
            "SELECT 1 FROM JobApplications WHERE JobId=? AND UserId=?",
            data["jobId"], request.user["uid"]
        )
        if cur.fetchone():
            conn.close()
            return jsonify(error="Already applied"), 409

        cur.execute("""
            INSERT INTO JobApplications (JobId, UserId, ResumeId, Status, AppliedDate)
            VALUES (?, ?, ?, 'pending', GETDATE())
        """, (
            data["jobId"],
            request.user["uid"],
            data.get("resumeId")
        ))

        conn.commit()
        conn.close()
        print(f"✅ Application created by user {request.user['uid']}")
        return jsonify(success=True), 201

    except Exception as e:
        print(f"❌ Apply job error: {e}")
        return jsonify(error="Failed to apply"), 500


@app.route("/applications/<int:aid>", methods=["PUT"])
@token_required(["recruiter", "admin"])
def update_application(aid):
    try:
        data = request.get_json()
        conn = db()
        cur = conn.cursor()

        if request.user["role"] == "admin":
            cur.execute("""
                UPDATE JobApplications 
                SET Status=?
                WHERE ApplicationId=?
            """, (data["status"], aid))
        else:
            cur.execute("""
                UPDATE JobApplications 
                SET Status=?
                WHERE ApplicationId=? AND JobId IN (
                    SELECT JobId FROM Jobs WHERE RecruiterId=?
                )
            """, (data["status"], aid, request.user["uid"]))

        conn.commit()
        conn.close()
        return jsonify(success=True), 200

    except Exception as e:
        print(f"❌ Update application error: {e}")
        return jsonify(error="Failed to update application"), 500


@app.route("/applications/<int:aid>", methods=["DELETE"])
@token_required(["candidate", "admin"])
def delete_application(aid):
    try:
        conn = db()
        cur = conn.cursor()
        
        if request.user["role"] == "admin":
            cur.execute("DELETE FROM JobApplications WHERE ApplicationId=?", aid)
        else:
            cur.execute(
                "DELETE FROM JobApplications WHERE ApplicationId=? AND UserId=?",
                aid, request.user["uid"]
            )
        
        conn.commit()
        conn.close()
        return jsonify(success=True), 200

    except Exception as e:
        print(f"❌ Delete application error: {e}")
        return jsonify(error="Failed to delete application"), 500


# ================= ANALYTICS =================
@app.route("/analytics/stats", methods=["GET"])
@token_required(["admin", "recruiter"])
def get_analytics():
    try:
        conn = db()
        cur = conn.cursor()
        
        stats = {}
        
        if request.user["role"] == "admin":
            cur.execute("SELECT Role, COUNT(*) as Count FROM Users WHERE IsActive=1 GROUP BY Role")
            stats["usersByRole"] = {row.Role: row.Count for row in cur.fetchall()}
            
            cur.execute("SELECT COUNT(*) as Count FROM Users WHERE IsActive=1")
            stats["totalUsers"] = cur.fetchone().Count
            
            cur.execute("SELECT COUNT(*) as Count FROM Jobs WHERE IsDeleted=0")
            stats["totalJobs"] = cur.fetchone().Count
            
            cur.execute("SELECT COUNT(*) as Count FROM JobApplications")
            stats["totalApplications"] = cur.fetchone().Count
            
            cur.execute("SELECT COUNT(*) as Count FROM Resumes WHERE IsDeleted=0")
            stats["totalResumes"] = cur.fetchone().Count
            
        elif request.user["role"] == "recruiter":
            cur.execute("SELECT COUNT(*) as Count FROM Jobs WHERE RecruiterId=? AND IsDeleted=0", request.user["uid"])
            stats["totalJobs"] = cur.fetchone().Count
            
            cur.execute("""
                SELECT COUNT(*) as Count 
                FROM JobApplications a
                JOIN Jobs j ON a.JobId=j.JobId
                WHERE j.RecruiterId=?
            """, request.user["uid"])
            stats["totalApplications"] = cur.fetchone().Count
        
        conn.close()
        return jsonify(success=True, data=stats), 200
        
    except Exception as e:
        print(f"❌ Analytics error: {e}")
        return jsonify(error="Failed to fetch analytics"), 500


# ================= HEALTH CHECK =================
@app.route("/health", methods=["GET"])
def health_check():
    return jsonify(status="healthy", message="Server is running"), 200


@app.route("/", methods=["GET"])
def index():
    return jsonify(
        message="Resume & Job Portal API",
        version="1.0.0",
        endpoints={
            "auth": ["/auth/login", "/auth/register"],
            "users": ["/users"],
            "resumes": ["/resumes"],
            "jobs": ["/jobs"],
            "applications": ["/applications"],
            "analytics": ["/analytics/stats"]
        }
    ), 200


# ================= ERROR HANDLERS =================
@app.errorhandler(404)
def not_found(error):
    return jsonify(error="Endpoint not found"), 404

@app.errorhandler(500)
def internal_error(error):
    return jsonify(error="Internal server error"), 500

@app.errorhandler(Exception)
def handle_exception(e):
    print(f"❌ Unhandled exception: {e}")
    return jsonify(error="An unexpected error occurred"), 500


# ================= RUN =================
if __name__ == "__main__":
    print("=" * 60)
    print("🚀 Resume & Job Portal API Server")
    print("=" * 60)
    print(f"📍 Server: http://127.0.0.1:5000")
    print(f"🌐 CORS: Enabled for all origins (development mode)")
    print(f"🔑 JWT Secret: {JWT_SECRET[:10]}...")
    print(f"🗄️  Database: ResumeBuilderDB")
    print("=" * 60)
    print("📋 Available Endpoints:")
    print("   POST   /auth/register")
    print("   POST   /auth/login")
    print("   GET    /users")
    print("   GET    /resumes")
    print("   GET    /jobs")
    print("   GET    /applications")
    print("   GET    /analytics/stats")
    print("=" * 60)
    print("✅ Server starting...\n")
    
    app.run(
        debug=True,
        host="127.0.0.1",
        port=5000,
        threaded=True
    )