"""
app/__init__.py

Minimal working version for UniTrack
"""

import sys
import os
import secrets
import hmac

# 🔥 FIX: ensure project root is always available
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from pathlib import Path
from flask import Flask, redirect, url_for, session, request, abort, jsonify, render_template, send_file
from flask_login import LoginManager, current_user, logout_user, login_required
from flask_migrate import Migrate
from werkzeug.middleware.proxy_fix import ProxyFix

from config import Config, is_hosted_environment, is_production_environment
from .database import db

# ✅ REGISTERED BLUEPRINTS
from .routes.auth_routes import auth_bp
from .routes.admin_views import admin_views_bp
from .routes.student_views import student_views_bp
from .routes.personal_views import personal_views_bp
from .routes.professor_views import professor_views_bp
from .routes.credential_views import credential_bp

# ✅ ADMIN SEED
from .services.admin_seed_service import seed_default_admin

# Flask-Login manager
login_manager = LoginManager()
migrate = Migrate()


@login_manager.user_loader
def load_user(user_id):
    from .services.user_service import get_user_by_id
    return get_user_by_id(int(user_id))


def create_app():

    app = Flask(__name__)

    app.config.from_object(Config)
    # Opt-in rollout; preserve the existing mandatory MFA policy.
    app.config['ADMIN_PASSKEYS_ENABLED'] = os.environ.get('UNITRACK_ADMIN_PASSKEYS', 'false').lower() == 'true'

    # Re-evaluate deployment markers at factory startup, even if Config was
    # imported before the environment was configured. Never weaken an already
    # detected hosted mode because a marker disappears.
    hosted = bool(app.config.get("IS_HOSTED") or is_hosted_environment())
    app.config["IS_HOSTED"] = hosted
    hardened = hosted or is_production_environment()

    # Trust the final reverse proxy only in the Render hosting environment.
    if hosted:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

    app.config["SQLALCHEMY_DATABASE_URI"] = Config.SQLALCHEMY_DATABASE_URI
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = Config.SQLALCHEMY_TRACK_MODIFICATIONS
    # Hosted and production services must supply the same persistent key
    # across restarts. Never read or generate a local fallback in these modes.
    # The minimum length is a configuration guard, not an entropy estimate.
    configured_key = os.environ.get("SECRET_KEY")
    if hardened and (not configured_key or len(configured_key.strip()) < 32):
        raise RuntimeError(
            "Set a unique, persistent SECRET_KEY with at least 32 characters "
            "in hosted and production environments."
        )
    # Only local development may use its existing private key file. Retain
    # the exact configured key; never silently trim or rotate it.
    if not configured_key:
        local_key_path = os.path.join(BASE_DIR, ".unitrack-secret")
        try:
            with open(local_key_path, "r", encoding="utf-8") as key_file:
                configured_key = key_file.read().strip()
        except FileNotFoundError:
            configured_key = secrets.token_urlsafe(48)
            try:
                with open(local_key_path, "x", encoding="utf-8") as key_file:
                    key_file.write(configured_key)
            except FileExistsError:
                with open(local_key_path, "r", encoding="utf-8") as key_file:
                    configured_key = key_file.read().strip()
        if not configured_key:
            raise RuntimeError("Local secret key file is empty.")
    app.config["SECRET_KEY"] = configured_key
    if hardened:
        # Deployment security invariants must not depend on stale imported
        # defaults or an explicit opt-out environment variable.
        app.config.update(
            DEBUG=False,
            SESSION_COOKIE_SECURE=True,
            SESSION_COOKIE_HTTPONLY=True,
            SESSION_COOKIE_SAMESITE="Lax",
            REMEMBER_COOKIE_SECURE=True,
            REMEMBER_COOKIE_HTTPONLY=True,
            REMEMBER_COOKIE_SAMESITE="Lax",
            ADMIN_MFA_REQUIRED=True,
            ENFORCE_OPERATOR_SCANS=True,
            ALLOW_LOCAL_SELF_ACCESS_SCANS=False,
        )

    # Configure private photo storage explicitly at factory startup. Local
    # storage remains the default; invalid cloud settings fail before DB init.
    from .services.photo_storage_config import configure_photo_storage
    configure_photo_storage(app)

    from .services.managed_database import configure_database_startup
    managed_database = configure_database_startup(app)

    db.init_app(app)
    migrate.init_app(app, db)

    login_manager.init_app(app)
    login_manager.login_view = None

    # ✅ GLOBAL LANGUAGE HELPERS
    TRANSLATIONS = {
        "en": {
            "dashboard": "Dashboard",
            "access_control": "Access Control",
            "access_scanner": "Access Scanner",
            "attendance_history": "Access History",
            "settings": "Settings",
            "configuration": "Configuration",
            "Configuration": "Configuration",
            "validation_codes": "Validation Codes",
            "users": "Users",
            "logout": "Logout",
            "student": "Student",
            "professor": "Professor",
            "staff": "Staff",
            "admin": "Admin",
            "active": "Active",
            "offline": "Offline",
            "welcome": "Welcome",
            "login": "Login",
            "register": "Register",
            "forgot_password": "Forgot Password",
            "reset_password": "Reset Password",
            "save": "Save",
            "cancel": "Cancel",
            "english": "English",
            "spanish": "Spanish",
            "student_dashboard_subtitle": "This is your main UniTrack dashboard. From here you can access your campus entry and exit history, open the access control scanner, and review your student account information.",
            "professor_dashboard_subtitle": "Welcome to your UniTrack professor dashboard. From here you can access your access control scanner and review your professor account information.",
            "admin_dashboard_subtitle": "Welcome to your UniTrack admin dashboard. From here you can manage users, validation codes, access control, and your administrator account information.",
            "user_id": "User ID",
            "inactive": "Inactive",
            "open_access_scanner": "Open Access Scanner",
            "view_attendance_history": "View Access History",
            "view_configuration": "View Configuration",
            "role": "Role",
            "your_role": "Your UniTrack role",
            "account_status": "Account Status",
            "session_state": "Session state",
            "unique_identifier": "Your unique identifier",
            "student_information": "Student Information",
            "student_info_subtitle": "Review your personal account details currently stored in UniTrack.",
            "professor_information": "Professor Information",
            "professor_info_subtitle": "Review your personal account details currently stored in UniTrack.",
            "admin_information": "Administrator Information",
            "admin_info_subtitle": "Review your administrator account details currently stored in UniTrack.",
            "full_name": "Full Name",
            "username": "Username",
            "email": "Email",
            "phone": "Phone",
            "status": "Status",
            "workspace": "Workspace",
            "student_panel_footer": "UniTrack Student Panel · Mobile Ready Layout",
            "admin_panel_footer": "UniTrack Admin Panel · Mobile Ready Layout",
            "show_password": "Show password",
            "university_name": "Polytechnic University of Baja California",

            "Access Control System": "Access Control System",
            "Use your QR code to check in or check out.": "Use your QR code to check in or check out.",
            "Staff Photo": "Staff Photo",
            "Staff ID / Username:": "Staff ID / Username:",
            "Inside Campus": "Inside Campus",
            "Outside Campus": "Outside Campus",
            "Latest Date": "Latest Date",
            "Check-In Time": "Check-In Time",
            "Check-Out Time": "Check-Out Time",
            "Hours": "Hours",
            "Date": "Date",
            "Search": "Search",
            "Your Access QR Code": "Your Access QR Code",
            "Staff Access QR Code": "Staff Access QR Code",
            "QR Payload": "QR Payload",
            "Copy": "Copy",
            "Copied!": "Copied!",
            "Failed": "Failed",
            "Backup QR ID Code": "Backup QR ID Code",
            "Check In": "Check In",
            "Check Out": "Check Out",
            "Current Status": "Current Status",
            "Staff:": "Staff:",
            "Username:": "Username:",
            "Status:": "Status:",
            "Last Check-In:": "Last Check-In:",
            "Last Check-Out:": "Last Check-Out:",
            "Hours Today:": "Hours Today:",
            "Access History": "Access History",
            "Review your recorded check-ins and check-outs.": "Review your recorded check-ins and check-outs.",
            "record": "record",
            "ID / Username": "ID / Username",
            "Check-In": "Check-In",
            "Check-Out": "Check-Out",
            "Campus access": "Campus access",
            "No access history available yet.": "No access history available yet.",

            "QR Scanner": "QR Scanner",
            "Access QR Scanner": "Access QR Scanner",
            "Simulate the access reader by pasting the staff QR code content.": "Simulate the access reader by pasting the staff QR code content.",
            "QR Content": "QR Content",
            "Scan QR": "Scan QR",
            "Clear": "Clear",
            "Successful Scan": "Successful Scan",
            "Message:": "Message:",
            "Action:": "Action:",
            "Name:": "Name:",
            "Check In:": "Check In:",
            "Check Out:": "Check Out:",
            "Failed Scan": "Failed Scan",
            "HTTP Status Code:": "HTTP Status Code:",
            "Quick Example": "Quick Example",
            "Paste a real QR value like one of these:": "Paste a real QR value like one of these:",

            "Staff Configuration": "Staff Configuration",
            "Staff Panel": "Staff Panel",
            "Manage your personal information and account settings.": "Manage your personal information and account settings.",
            "Update your personal information, security, preferences, and profile image.": "Update your personal information, security, preferences, and profile image.",
            "Profile Photo": "Profile Photo",
            "Upload Photo": "Upload Photo",
            "Contact Information": "Contact Information",
            "First Name": "First Name",
            "Last Name": "Last Name",
            "Security": "Security",
            "Current Password": "Current Password",
            "New Password": "New Password",
            "Confirm Password": "Confirm Password",
            "Save Changes": "Save Changes",

            "Professor Photo": "Professor Photo",
            "Professor ID / Username:": "Professor ID / Username:",
            "Professor Access QR Code": "Professor Access QR Code",
            "Professor:": "Professor:",
            "Simulate the access reader by pasting the professor QR code content.": "Simulate the access reader by pasting the professor QR code content.",
            "Professor Configuration": "Professor Configuration",
            "Professor Panel": "Professor Panel",
            "Manage your professor information and account settings.": "Manage your professor information and account settings.",
            "Update your professor information, security, preferences, and profile image.": "Update your professor information, security, preferences, and profile image.",

            "Admin Panel": "Admin Panel",
            "Admin Configuration": "Admin Configuration",
            "Manage your administrator information and account settings.": "Manage your administrator information and account settings.",
            "Update your administrator information, security, preferences, and profile image.": "Update your administrator information, security, preferences, and profile image.",
            "Administrator": "Administrator",
            "Admin Access QR Code": "Admin Access QR Code",
            "Admin Photo": "Admin Photo",
            "Admin ID / Username:": "Admin ID / Username:",
            "Admin:": "Admin:",
            "Simulate the access reader by pasting the admin QR code content.": "Simulate the access reader by pasting the admin QR code content.",
            "Manage Users": "Manage Users",
            "Manage registered users in UniTrack.": "Manage registered users in UniTrack.",
            "Search users by name, email, username, role, or user ID.": "Search users by name, email, username, role, or user ID.",
            "Validation Code Management": "Validation Code Management",
            "Create and review validation codes for user registration.": "Create and review validation codes for user registration.",
            "Create Validation Code": "Create Validation Code",
            "Code": "Code",
            "Generated By": "Generated By",
            "Expires At": "Expires At",
            "Created At": "Created At",
            "Used": "Used",
            "Unused": "Unused",
            "Used At": "Used At",
            "Used By": "Used By",
            "Actions": "Actions",
            "Edit": "Edit",
            "Delete": "Delete",
            "Change Role": "Change Role",
            "Change Password": "Change Password",
            "Update User ID": "Update User ID",
            "User Management": "User Management",
            "Search by name, username, email, phone, or user ID": "Search by name, username, email, phone, or user ID",
            "All Roles": "All Roles",
            "No users found.": "No users found.",
            "No validation codes found.": "No validation codes found.",
            "Password": "Password",
            "Confirm New Password": "Confirm New Password",
            "Select Role": "Select Role",
            "Delete User": "Delete User",
            "Edit User": "Edit User",
            "Update user information.": "Update user information.",
            "Update User ID Code": "Update User ID Code",
            "Generate Code": "Generate Code",
            "Expiration": "Expiration",
            "Role:": "Role:",
            "Email:": "Email:",
            "Phone:": "Phone:",
            "User ID:": "User ID:",

            "Admin Dashboard": "Admin Dashboard",
            "Admin Overview": "Admin Overview",
            "Monitor validation codes, access activity, and live system totals from one control center.": "Monitor validation codes, access activity, and live system totals from one control center.",
            "Welcome to the UniTrack Admin Control Center": "Welcome to the UniTrack Admin Control Center",
            "This dashboard is the first admin version aligned with the student design system. From here, administrators will manage validation codes, review live access totals, monitor active users, and control access operations for students, teachers, staff, and admins.": "This dashboard is the first admin version aligned with the student design system. From here, administrators will manage validation codes, review live access totals, monitor active users, and control access operations for students, teachers, staff, and admins.",
            "Created Codes": "Created Codes",
            "All generated codes in the system": "All generated codes in the system",
            "Used Codes": "Used Codes",
            "Codes already consumed by users": "Codes already consumed by users",
            "Active Users Today": "Active Users Today",
            "Users currently active in today’s flow": "Users currently active in today’s flow",
            "Students Signed In": "Students Signed In",
            "Registered student accounts currently tracked": "Registered student accounts currently tracked",
            "Today Check-Ins": "Today Check-Ins",
            "All check-in records detected today": "All check-in records detected today",
            "Today Check-Outs": "Today Check-Outs",
            "All check-out records detected today": "All check-out records detected today",
            "Today Activity by Role": "Today Activity by Role",
            "Quick role breakdown for daily access and live activity totals.": "Quick role breakdown for daily access and live activity totals.",
            "Students": "Students",
            "Teachers": "Teachers",
            "Checked In:": "Checked In:",
            "Checked Out:": "Checked Out:",
            "Active Today:": "Active Today:",
            "Validation Code Overview": "Validation Code Overview",
            "Initial admin dashboard block for code activity and role-based creation tracking.": "Initial admin dashboard block for code activity and role-based creation tracking.",
            "Expires": "Expires",
            "Expired": "Expired",
            "No limit": "No limit",
            "No validation codes available yet.": "No validation codes available yet.",
            "Quick Actions": "Quick Actions",
            "Fast navigation for the first admin build. These sections can be expanded later without changing the design system.": "Fast navigation for the first admin build. These sections can be expanded later without changing the design system.",
            "Create New Validation Code": "Create New Validation Code",
            "Open the validation-code section to create role-based codes with time expiration.": "Open the validation-code section to create role-based codes with time expiration.",
            "Open Validation Codes": "Open Validation Codes",
            "Review Active Users": "Review Active Users",
            "Open user monitoring to review who is active and how many role accounts exist.": "Open user monitoring to review who is active and how many role accounts exist.",
            "Open Users": "Open Users",
            "Access Control Monitor": "Access Control Monitor",
            "Check live check-in and check-out flow for all tracked roles and today’s activity.": "Check live check-in and check-out flow for all tracked roles and today’s activity.",
            "Open Access Control": "Open Access Control",
            "Access Search": "Access Search",
            "Search by name, ID, role, and date to review access records.": "Search by name, ID, role, and date to review access records.",
            "Search by full name or ID": "Search by full name or ID",
            "Teacher": "Teacher",
            "ID": "ID",
            "Name": "Name",
            "Active": "Active",
            "Closed": "Closed",
            "Pending": "Pending",
            "No access history data available yet.": "No access history data available yet.",
            "Live Presence Feed": "Live Presence Feed",
            "People currently active or recently updated in the system.": "People currently active or recently updated in the system.",
            "ID:": "ID:",
            "Last Action:": "Last Action:",
            "Time:": "Time:",
            "No live activity yet": "No live activity yet",
            "Waiting": "Waiting",
            "Live presence data will appear here once access activity is available.": "Live presence data will appear here once access activity is available.",
            "System Notes": "System Notes",
            "Planned admin-only control features based on your system design.": "Planned admin-only control features based on your system design.",
            "Role-Based Code Expiration": "Role-Based Code Expiration",
            "Ready": "Ready",
            "Validation codes are designed to support role selection and time limits like 24 or 48 hours.": "Validation codes are designed to support role selection and time limits like 24 or 48 hours.",
            "Admin Access Participation": "Admin Access Participation",
            "Included": "Included",
            "Admins will also use the same access-control flow, QR logic, and history structure as other roles.": "Admins will also use the same access-control flow, QR logic, and history structure as other roles.",
            "Recent Admin Activity": "Recent Admin Activity",
            "Latest admin operations and important updates.": "Latest admin operations and important updates.",
            "No admin activity yet": "No admin activity yet",
            "Empty": "Empty",
            "New admin actions will appear here once dashboard logic is connected.": "New admin actions will appear here once dashboard logic is connected.",
            "View Users": "View Users",
        },
        "es": {
            "dashboard": "Tablero",
            "access_control": "Control de Acceso",
            "access_scanner": "Escáner de Acceso",
            "attendance_history": "Historial de Acceso",
            "settings": "Configuración",
            "configuration": "Configuración",
            "Configuration": "Configuración",
            "validation_codes": "Códigos de Validación",
            "users": "Usuarios",
            "logout": "Cerrar Sesión",
            "student": "Estudiante",
            "professor": "Profesor",
            "staff": "Personal",
            "admin": "Administrador",
            "active": "Activo",
            "offline": "Desconectado",
            "welcome": "Bienvenido",
            "login": "Iniciar Sesión",
            "register": "Registrarse",
            "forgot_password": "Olvidé mi Contraseña",
            "reset_password": "Restablecer Contraseña",
            "save": "Guardar",
            "cancel": "Cancelar",
            "english": "Inglés",
            "spanish": "Español",
            "student_dashboard_subtitle": "Este es tu tablero principal de UniTrack. Desde aquí puedes consultar tu historial de entradas y salidas, abrir el escáner de control de acceso y revisar la información de tu cuenta estudiantil.",
            "professor_dashboard_subtitle": "Bienvenido a tu tablero de profesor de UniTrack. Desde aquí puedes acceder a tu escáner de control de acceso y revisar la información de tu cuenta de profesor.",
            "admin_dashboard_subtitle": "Bienvenido a tu tablero de administrador de UniTrack. Desde aquí puedes gestionar usuarios, códigos de validación, control de acceso y la información de tu cuenta de administrador.",
            "user_id": "ID de Usuario",
            "inactive": "Inactivo",
            "open_access_scanner": "Abrir Escáner de Acceso",
            "view_attendance_history": "Ver Historial de Acceso",
            "view_configuration": "Ver Configuración",
            "role": "Rol",
            "your_role": "Tu rol en UniTrack",
            "account_status": "Estado de la Cuenta",
            "session_state": "Estado de la sesión",
            "unique_identifier": "Tu identificador único",
            "student_information": "Información del Estudiante",
            "student_info_subtitle": "Revisa los datos personales de tu cuenta almacenados actualmente en UniTrack.",
            "professor_information": "Información del Profesor",
            "professor_info_subtitle": "Revisa los datos personales de tu cuenta almacenados actualmente en UniTrack.",
            "admin_information": "Información del Administrador",
            "admin_info_subtitle": "Revisa los datos de tu cuenta de administrador almacenados actualmente en UniTrack.",
            "full_name": "Nombre Completo",
            "username": "Nombre de Usuario",
            "email": "Correo Electrónico",
            "phone": "Teléfono",
            "status": "Estado",
            "workspace": "Espacio de Trabajo",
            "student_panel_footer": "Tablero del Estudiante UniTrack · Diseño Adaptado a Móviles",
            "admin_panel_footer": "Tablero del Administrador UniTrack · Diseño Adaptado a Móviles",
            "show_password": "Mostrar contraseña",
            "university_name": "Universidad Politécnica de Baja California",

            "Access Control System": "Sistema de Control de Acceso",
            "Use your QR code to check in or check out.": "Usa tu código QR para registrar entrada o salida.",
            "Staff Photo": "Foto del Personal",
            "Staff ID / Username:": "ID del Personal / Usuario:",
            "Inside Campus": "Dentro del Campus",
            "Outside Campus": "Fuera del Campus",
            "Latest Date": "Última Fecha",
            "Check-In Time": "Hora de Entrada",
            "Check-Out Time": "Hora de Salida",
            "Hours": "Horas",
            "Date": "Fecha",
            "Search": "Buscar",
            "Your Access QR Code": "Tu Código QR de Acceso",
            "Staff Access QR Code": "Código QR de Acceso del Personal",
            "QR Payload": "Contenido del QR",
            "Copy": "Copiar",
            "Copied!": "¡Copiado!",
            "Failed": "Error",
            "Backup QR ID Code": "Código QR de Respaldo",
            "Check In": "Registrar Entrada",
            "Check Out": "Registrar Salida",
            "Current Status": "Estado Actual",
            "Staff:": "Personal:",
            "Username:": "Usuario:",
            "Status:": "Estado:",
            "Last Check-In:": "Última Entrada:",
            "Last Check-Out:": "Última Salida:",
            "Hours Today:": "Horas Hoy:",
            "Access History": "Historial de Acceso",
            "Review your recorded check-ins and check-outs.": "Revisa tus entradas y salidas registradas.",
            "record": "registro",
            "ID / Username": "ID / Usuario",
            "Check-In": "Entrada",
            "Check-Out": "Salida",
            "Campus access": "Acceso al campus",
            "No access history available yet.": "Aún no hay historial de acceso disponible.",

            "QR Scanner": "Escáner QR",
            "Access QR Scanner": "Escáner QR de Acceso",
            "Simulate the access reader by pasting the staff QR code content.": "Simula el lector de acceso pegando el contenido del código QR del personal.",
            "QR Content": "Contenido QR",
            "Scan QR": "Escanear QR",
            "Clear": "Limpiar",
            "Successful Scan": "Escaneo Exitoso",
            "Message:": "Mensaje:",
            "Action:": "Acción:",
            "Name:": "Nombre:",
            "Check In:": "Entrada:",
            "Check Out:": "Salida:",
            "Failed Scan": "Escaneo Fallido",
            "HTTP Status Code:": "Código de Estado HTTP:",
            "Quick Example": "Ejemplo Rápido",
            "Paste a real QR value like one of these:": "Pega un valor QR real como uno de estos:",

            "Staff Configuration": "Configuración del Personal",
            "Staff Panel": "Área del Personal",
            "Manage your personal information and account settings.": "Administra tu información personal y la configuración de tu cuenta.",
            "Update your personal information, security, preferences, and profile image.": "Actualiza tu información personal, seguridad, preferencias e imagen de perfil.",
            "Profile Photo": "Foto de Perfil",
            "Upload Photo": "Subir Foto",
            "Contact Information": "Información de Contacto",
            "First Name": "Nombre",
            "Last Name": "Apellido",
            "Security": "Seguridad",
            "Current Password": "Contraseña Actual",
            "New Password": "Nueva Contraseña",
            "Confirm Password": "Confirmar Contraseña",
            "Save Changes": "Guardar Cambios",

            "Professor Photo": "Foto del Profesor",
            "Professor ID / Username:": "ID del Profesor / Usuario:",
            "Professor Access QR Code": "Código QR de Acceso del Profesor",
            "Professor:": "Profesor:",
            "Simulate the access reader by pasting the professor QR code content.": "Simula el lector de acceso pegando el contenido del código QR del profesor.",
            "Professor Configuration": "Configuración del Profesor",
            "Professor Panel": "Área del Profesor",
            "Manage your professor information and account settings.": "Administra tu información de profesor y la configuración de tu cuenta.",
            "Update your professor information, security, preferences, and profile image.": "Actualiza tu información de profesor, seguridad, preferencias e imagen de perfil.",

            "Admin Panel": "Área de Administración",
            "Admin Configuration": "Configuración del Administrador",
            "Manage your administrator information and account settings.": "Administra la información de tu administrador y la configuración de tu cuenta.",
            "Update your administrator information, security, preferences, and profile image.": "Actualiza la información de tu administrador, seguridad, preferencias e imagen de perfil.",
            "Administrator": "Administrador",
            "Admin Access QR Code": "Código QR de Acceso del Administrador",
            "Admin Photo": "Foto del Administrador",
            "Admin ID / Username:": "ID del Administrador / Usuario:",
            "Admin:": "Administrador:",
            "Simulate the access reader by pasting the admin QR code content.": "Simula el lector de acceso pegando el contenido del código QR del administrador.",
            "Manage Users": "Gestionar Usuarios",
            "Manage registered users in UniTrack.": "Gestiona los usuarios registrados en UniTrack.",
            "Search users by name, email, username, role, or user ID.": "Busca usuarios por nombre, correo, usuario, rol o ID de usuario.",
            "Validation Code Management": "Gestión de Códigos de Validación",
            "Create and review validation codes for user registration.": "Crea y revisa códigos de validación para el registro de usuarios.",
            "Create Validation Code": "Crear Código de Validación",
            "Code": "Código",
            "Generated By": "Generado Por",
            "Expires At": "Expira El",
            "Created At": "Creado El",
            "Used": "Usado",
            "Unused": "Sin Usar",
            "Used At": "Usado El",
            "Used By": "Usado Por",
            "Actions": "Acciones",
            "Edit": "Editar",
            "Delete": "Eliminar",
            "Change Role": "Cambiar Rol",
            "Change Password": "Cambiar Contraseña",
            "Update User ID": "Actualizar ID de Usuario",
            "User Management": "Gestión de Usuarios",
            "Search by name, username, email, phone, or user ID": "Buscar por nombre, usuario, correo, teléfono o ID de usuario",
            "All Roles": "Todos los Roles",
            "No users found.": "No se encontraron usuarios.",
            "No validation codes found.": "No se encontraron códigos de validación.",
            "Password": "Contraseña",
            "Confirm New Password": "Confirmar Nueva Contraseña",
            "Select Role": "Seleccionar Rol",
            "Delete User": "Eliminar Usuario",
            "Edit User": "Editar Usuario",
            "Update user information.": "Actualiza la información del usuario.",
            "Update User ID Code": "Actualizar Código ID de Usuario",
            "Generate Code": "Generar Código",
            "Expiration": "Expiración",
            "Role:": "Rol:",
            "Email:": "Correo:",
            "Phone:": "Teléfono:",
            "User ID:": "ID de Usuario:",

            "Admin Dashboard": "Tablero del Administrador",
            "Admin Overview": "Resumen del Administrador",
            "Monitor validation codes, access activity, and live system totals from one control center.": "Monitorea códigos de validación, actividad de acceso y totales en vivo del sistema desde un solo centro de control.",
            "Welcome to the UniTrack Admin Control Center": "Bienvenido al Centro de Control de Administrador de UniTrack",
            "This dashboard is the first admin version aligned with the student design system. From here, administrators will manage validation codes, review live access totals, monitor active users, and control access operations for students, teachers, staff, and admins.": "Este tablero es la primera versión de administrador alineada con el sistema de diseño estudiantil. Desde aquí, los administradores gestionarán códigos de validación, revisarán totales de acceso en vivo, monitorearán usuarios activos y controlarán operaciones de acceso para estudiantes, profesores, personal y administradores.",
            "Created Codes": "Códigos Creados",
            "All generated codes in the system": "Todos los códigos generados en el sistema",
            "Used Codes": "Códigos Usados",
            "Codes already consumed by users": "Códigos ya utilizados por los usuarios",
            "Active Users Today": "Usuarios Activos Hoy",
            "Users currently active in today’s flow": "Usuarios actualmente activos en el flujo de hoy",
            "Students Signed In": "Estudiantes Registrados",
            "Registered student accounts currently tracked": "Cuentas de estudiantes registradas actualmente",
            "Today Check-Ins": "Entradas de Hoy",
            "All check-in records detected today": "Todos los registros de entrada detectados hoy",
            "Today Check-Outs": "Salidas de Hoy",
            "All check-out records detected today": "Todos los registros de salida detectados hoy",
            "Today Activity by Role": "Actividad de Hoy por Rol",
            "Quick role breakdown for daily access and live activity totals.": "Resumen rápido por rol para accesos diarios y totales de actividad en vivo.",
            "Students": "Estudiantes",
            "Teachers": "Profesores",
            "Checked In:": "Entradas:",
            "Checked Out:": "Salidas:",
            "Active Today:": "Activos Hoy:",
            "Validation Code Overview": "Resumen de Códigos de Validación",
            "Initial admin dashboard block for code activity and role-based creation tracking.": "Bloque inicial del tablero de administrador para actividad de códigos y seguimiento de creación por rol.",
            "Expires": "Expira",
            "Expired": "Expirado",
            "No limit": "Sin límite",
            "No validation codes available yet.": "No hay códigos de validación disponibles todavía.",
            "Quick Actions": "Acciones Rápidas",
            "Fast navigation for the first admin build. These sections can be expanded later without changing the design system.": "Navegación rápida para la primera versión del administrador. Estas secciones pueden ampliarse después sin cambiar el sistema de diseño.",
            "Create New Validation Code": "Crear Nuevo Código de Validación",
            "Open the validation-code section to create role-based codes with time expiration.": "Abre la sección de códigos de validación para crear códigos por rol con tiempo de expiración.",
            "Open Validation Codes": "Abrir Códigos de Validación",
            "Review Active Users": "Revisar Usuarios Activos",
            "Open user monitoring to review who is active and how many role accounts exist.": "Abre el monitoreo de usuarios para revisar quién está activo y cuántas cuentas existen por rol.",
            "Open Users": "Abrir Usuarios",
            "Access Control Monitor": "Monitor de Control de Acceso",
            "Check live check-in and check-out flow for all tracked roles and today’s activity.": "Revisa el flujo en vivo de entradas y salidas para todos los roles registrados y la actividad de hoy.",
            "Open Access Control": "Abrir Control de Acceso",
            "Access Search": "Búsqueda de Accesos",
            "Search by name, ID, role, and date to review access records.": "Busca por nombre, ID, rol y fecha para revisar registros de acceso.",
            "Search by full name or ID": "Buscar por nombre completo o ID",
            "Teacher": "Profesor",
            "ID": "ID",
            "Name": "Nombre",
            "Active": "Activo",
            "Closed": "Cerrado",
            "Pending": "Pendiente",
            "No access history data available yet.": "Aún no hay datos de historial de acceso disponibles.",
            "Live Presence Feed": "Actividad en Vivo",
            "People currently active or recently updated in the system.": "Personas actualmente activas o recientemente actualizadas en el sistema.",
            "ID:": "ID:",
            "Last Action:": "Última Acción:",
            "Time:": "Hora:",
            "No live activity yet": "Aún no hay actividad en vivo",
            "Waiting": "En Espera",
            "Live presence data will appear here once access activity is available.": "Los datos de actividad en vivo aparecerán aquí una vez que haya actividad de acceso disponible.",
            "System Notes": "Notas del Sistema",
            "Planned admin-only control features based on your system design.": "Funciones de control solo para administradores planificadas según el diseño de tu sistema.",
            "Role-Based Code Expiration": "Expiración de Código por Rol",
            "Ready": "Listo",
            "Validation codes are designed to support role selection and time limits like 24 or 48 hours.": "Los códigos de validación están diseñados para admitir selección de rol y límites de tiempo como 24 o 48 horas.",
            "Admin Access Participation": "Participación de Acceso del Administrador",
            "Included": "Incluido",
            "Admins will also use the same access-control flow, QR logic, and history structure as other roles.": "Los administradores también usarán el mismo flujo de control de acceso, lógica QR y estructura de historial que los otros roles.",
            "Recent Admin Activity": "Actividad Reciente del Administrador",
            "Latest admin operations and important updates.": "Últimas operaciones del administrador y actualizaciones importantes.",
            "No admin activity yet": "Aún no hay actividad del administrador",
            "Empty": "Vacío",
            "New admin actions will appear here once dashboard logic is connected.": "Las nuevas acciones del administrador aparecerán aquí una vez que la lógica del tablero esté conectada.",
            "View Users": "Ver Usuarios",
        },
    }

    # Add translations for legacy admin pages and system notifications.
    from .translations_admin import ADMIN_SPANISH
    TRANSLATIONS["es"].update(ADMIN_SPANISH)

    def get_current_language():
        # The language explicitly chosen in this browser takes priority.
        # Do not overwrite Spanish with an older account preference on login.
        session_language = session.get("language")
        if session_language in {"en", "es"}:
            return session_language

        if current_user.is_authenticated:
            user_language = getattr(current_user, "language", None)
            if user_language in {"en", "es"}:
                session["language"] = user_language
                return user_language

        session["language"] = "en"
        return "en"

    def t(key):
        language = get_current_language()
        dictionary = TRANSLATIONS.get(language, TRANSLATIONS["en"])
        if key in dictionary:
            return dictionary[key]
        if language == "es":
            for prefix in ("Validation code created successfully: ", "User deleted successfully: ", "Email error: "):
                if str(key).startswith(prefix):
                    return ADMIN_SPANISH[prefix] + str(key)[len(prefix):]
        return key

    def display_user_name(user, username=None):
        # Keep actual account names untouched. Translate only the default
        # system administrator's built-in display name, never its stored data.
        if isinstance(user, dict):
            name = str(user.get("full_name") or "").strip()
            username = username or user.get("username")
        elif isinstance(user, str):
            name = user.strip()
        else:
            first_name = str(getattr(user, "first_name", "") or "").strip()
            last_name = str(getattr(user, "last_name", "") or "").strip()
            name = f"{first_name} {last_name}".strip()
            username = username or getattr(user, "username", "")

        if str(username or "").strip().lower() == "admin" and name == "System Administrator":
            return t("System Administrator")
        return name

    def csrf_token():
        """Create an unpredictable per-session token for HTML form submissions."""
        token = session.get("csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["csrf_token"] = token
        return token

    def _get_visible_university_notices():
        """Only logged-in, active users may read notices for their own role."""
        if not current_user.is_authenticated or not getattr(current_user, "is_active_user", False):
            return []
        try:
            from .models.university_notice_model import UniversityNotice
            from app.database import db
            role = str(getattr(current_user, "role", "") or "").lower()
            return db.session.execute(
                db.select(UniversityNotice)
                .where(
                    UniversityNotice.is_active.is_(True),
                    UniversityNotice.audience.in_(("all", role)),
                )
                .order_by(UniversityNotice.created_at.desc(), UniversityNotice.id.desc())
                .limit(5)
            ).scalars().all()
        except Exception:
            app.logger.exception("University notice read failed")
            return []

    def _get_unread_university_notice_count():
        """A private per-user sidebar badge (never counts other roles' notices)."""
        if not current_user.is_authenticated:
            return 0
        try:
            from .services.university_notice_service import unread_notice_count
            return unread_notice_count(current_user)
        except Exception:
            app.logger.exception("University notice count failed")
            return 0

    def _get_unread_messages_count():
        if not current_user.is_authenticated or not getattr(current_user, "is_active_user", False):
            return 0
        try:
            from .models.contact_message_model import ContactMessage
            from .models.support_reply_model import SupportReply, SupportReportSender
            if current_user.role == "administrativo":
                from .models.support_conversation_model import SupportChatMessage
                new_reports = db.session.execute(
                    db.select(db.func.count(ContactMessage.id)).where(
                        ContactMessage.status == "new"
                    )
                ).scalar_one()
                unread_followups = db.session.execute(
                    db.select(db.func.count(SupportChatMessage.id)).where(
                        SupportChatMessage.admin_read_at.is_(None)
                    )
                ).scalar_one()
                return new_reports + unread_followups
            return db.session.execute(db.select(db.func.count(SupportReply.id)).where(
                SupportReply.recipient_user_id == current_user.id,
                SupportReply.read_at.is_(None)
            )).scalar_one()
        except Exception:
            app.logger.exception("Failed reading support-message unread count")
            return 0

    @app.context_processor
    def inject_global_translations():
        return {
            "t": t,
            "display_user_name": display_user_name,
            "csrf_token": csrf_token,
            "current_language": get_current_language(),
            "global_notices": _get_visible_university_notices(),
            "notice_unread_count": _get_unread_university_notice_count(),
            "message_unread_count": _get_unread_messages_count(),
        }

    # ✅ REGISTER BLUEPRINTS
    app.register_blueprint(auth_bp)
    from .routes.admin_passkey_routes import passkey_bp
    app.register_blueprint(passkey_bp)
    app.register_blueprint(admin_views_bp)
    app.register_blueprint(student_views_bp)
    app.register_blueprint(personal_views_bp)
    app.register_blueprint(professor_views_bp)
    app.register_blueprint(credential_bp)

    with app.app_context():
        # minimal models load
        from .models.user_model import User
        from .models.validation_code_model import ValidationCode
        from .models.academic_models import UniversityClass, ClassEnrollment, ClassMeeting, ClassAttendance
        from .models.admin_audit_model import AdminAuditLog
        from .models.scan_token_model import ScanToken
        from .models.permanent_credential_model import PermanentCredential, CredentialReplacementRequest
        from .models.visitor_access_model import VisitorRequest, VisitorPass, VisitorAccessLog, VisitorPassPhoto
        from .models.access_scan_pair_model import AccessScanPair
        from .models.validation_revocation_model import ValidationCodeRevocation
        from .models.user_presence_model import UserPresence
        from .models.university_notice_model import UniversityNotice
        from .models.university_notice_read_model import UniversityNoticeRead
        from .models.auth_attempt_model import AuthAttempt
        from .models.contact_message_model import ContactMessage
        from .models.support_reply_model import SupportReply, SupportReportSender
        from .models.support_conversation_model import SupportChatState, SupportChatMessage
        from .models.admin_mfa_model import AdminMFA, AdminMFARecoveryCode
        from .models.password_history_model import PasswordHistory
        from .models.login_security_model import LoginSecurityState

        if managed_database:
            from .services.managed_database import verify_managed_database
            verify_managed_database(db.engine, db.metadata, optional_passkeys=not app.config['ADMIN_PASSKEYS_ENABLED'])
        else:
            db.create_all()
            seed_default_admin()

    @app.route("/account/profile-photo", methods=["GET"])
    @login_required
    def private_profile_photo():
        """Serve only the signed-in user's picture; no guessable photo filename.

        Old local uploads are read from static for compatibility, but may not
        be requested using Flask's public /static/upload URLs. New uploads are
        kept outside static altogether.
        """
        user = current_user
        if not getattr(user, "is_active_user", True):
            abort(403)
        value = str(
            getattr(user, "photo_path", None)
            or getattr(user, "profile_image", None)
            or getattr(user, "image", None)
            or ""
        ).strip().replace("\\", "/")
        value = value.lstrip("/")
        if value.startswith("app/static/"):
            value = value[len("app/static/"):]
        elif value.startswith("static/"):
            value = value[len("static/"):]

        # Remote reads are permitted only after the existing account checks.
        from .services.cloud_photo_response import CLOUD_PREFIX, serve_cloud_photo
        if value.startswith(CLOUD_PREFIX):
            return serve_cloud_photo(value)

        private_prefix = "private_uploads/profile_photos/"
        legacy_prefixes = (
            "uploads/profile_photos/", "uploads/admins/",
            "uploads/students/", "uploads/staff/", "img/profiles/",
        )
        if value.startswith(private_prefix):
            root = Path(BASE_DIR).resolve()
            candidate = root / value
        elif value.startswith(legacy_prefixes):
            root = Path(app.static_folder).resolve()
            candidate = root / value
        else:
            abort(404)

        candidate = candidate.resolve()
        if (not candidate.is_relative_to(root)
                or candidate.suffix.lower() not in {
                    ".jpg", ".jpeg", ".png", ".webp", ".gif"
                }
                or not candidate.is_file()):
            abort(404)

        response = send_file(candidate, conditional=True)
        response.headers["Cache-Control"] = "private, no-store, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.before_request
    def deny_public_account_uploads():
        """Block public access to legacy profile photographs via Flask static.

        Web-server production deployments must also exclude these upload
        folders from any independently served static directories.
        """
        if request.path.startswith((
            "/static/uploads/", "/static/img/profiles/",
        )):
            abort(403)

    @app.before_request
    def require_valid_authentication_session():
        """Revoke existing cookies after password changes and enforce temp passwords.

        A missing binding (including a remember-me cookie from an old release)
        must reauthenticate, never silently acquire a new valid binding.
        """
        if not current_user.is_authenticated:
            return
        if request.endpoint in {"static", "favicon"}:
            return
        from .utils.session_security import is_current_password_session
        if not is_current_password_session(current_user):
            logout_user()
            session.pop("password_session_tag", None)
            if request.is_json:
                return jsonify({"success": False, "error": "Session expired. Sign in again."}), 401
            return redirect(url_for("auth.login_page"))
        if getattr(current_user, "must_change_password", False):
            # The user may only change their temporary password or log out.
            allowed = {
                "auth.forced_password_change_page",
                "auth.logout",
                "auth.change_password",
                "auth.me",
                "static",
            }
            if request.endpoint not in allowed:
                if request.is_json:
                    return jsonify({"success": False, "error": "You must change your temporary password."}), 403
                return redirect(url_for("auth.forced_password_change_page"))
            return

        if str(getattr(current_user, "role", "")).strip().lower() == "administrativo":
            from .models.admin_mfa_model import AdminMFA
            from .utils.session_security import admin_factor_session_tag
            record = db.session.get(AdminMFA, current_user.id)
            enabled = bool(record and record.enabled_at)
            is_verified = enabled and hmac.compare_digest(
                str(session.get("admin_mfa_verified") or ""),
                admin_factor_session_tag(current_user, record)
            )
            # The challenge/setup pages and logout remain available; all
            # other administrative pages require a verified second factor.
            exempt = {"auth.admin_mfa_setup", "auth.admin_mfa_verify", "auth.logout"}
            # Passkey-authenticated sessions cease to qualify after credential revocation.
            passkey_id = session.get('admin_passkey_id')
            if passkey_id is not None:
                from .models.admin_passkey_model import AdminPasskey
                valid_key = (app.config['ADMIN_PASSKEYS_ENABLED'] and db.session.execute(
                    db.select(AdminPasskey.id).where(AdminPasskey.id == passkey_id,
                        AdminPasskey.user_id == current_user.id)).scalar_one_or_none() is not None)
                if not valid_key:
                    is_verified = False
                    session.pop('admin_mfa_verified', None)
                    session.pop('admin_mfa_verified_at', None)
                    session.pop('admin_passkey_id', None)
            exempt.update({'passkeys.authenticate_options', 'passkeys.authenticate_finish'})
            if request.endpoint in exempt:
                return
            if enabled and not is_verified:
                if request.is_json:
                    return jsonify({"success": False, "error": "Administrator 2FA is required."}), 403
                return redirect(url_for("auth.admin_mfa_verify"))
            if not enabled and app.config.get("ADMIN_MFA_REQUIRED"):
                if request.is_json:
                    return jsonify({"success": False, "error": "Set up administrator 2FA."}), 403
                return redirect(url_for("auth.admin_mfa_setup"))

    @app.before_request
    def update_recent_user_activity():
        """Refresh active-user heartbeat at most once per 30 seconds."""
        if not current_user.is_authenticated or request.endpoint in {"static", "favicon"}:
            return
        # Revoke active sessions immediately when an administrator suspends an account.
        if not getattr(current_user, "is_active_user", True):
            logout_user()
            return redirect(url_for("auth.login_page"))
        from datetime import datetime, timedelta
        from .models.user_presence_model import UserPresence
        now = datetime.utcnow()
        try:
            presence = db.session.get(UserPresence, current_user.id)
            if presence is None:
                db.session.add(UserPresence(user_id=current_user.id, last_seen_at=now))
            elif presence.last_seen_at > now - timedelta(seconds=30):
                return
            else:
                presence.last_seen_at = now
            db.session.commit()
        except Exception:
            db.session.rollback()
            app.logger.exception("Could not update user presence")

    @app.before_request
    def protect_mutating_requests():
        """CSRF protection for HTML forms and DB-backed auth throttling."""
        if request.method not in {"POST", "PUT", "PATCH", "DELETE"}:
            return
        from sqlalchemy.exc import SQLAlchemyError
        from .services.auth_rate_limit_service import (
            RateLimiterUnavailable, reserve_auth_attempt,
        )

        route = request.path
        if app.config.get("ENFORCE_OPERATOR_SCANS") and route in {
            "/student/access-control/check-in", "/student/access-control/check-out",
            "/personal/access-control/check-in", "/personal/access-control/check-out",
            "/professor/access-control/check-in", "/professor/access-control/check-out",
            "/admin/access-control/check-in", "/admin/access-control/check-out",
        }:
            abort(403, description="Campus check-in/out requires an authorized QR scanner.")
        action = None
        limit = None
        period_seconds = 60
        if route in {"/auth/login", "/auth/login-page"}:
            action, limit = "login", 12
        elif route in {"/auth/register", "/auth/register-page"}:
            action, limit, period_seconds = "register", 5, 600
        elif route == "/auth/forgot-password":
            action, limit, period_seconds = "recovery", 5, 600
        elif route == "/auth/reset-password":
            action, limit, period_seconds = "reset", 10, 600
        elif route == "/auth/unlock-login":
            action, limit, period_seconds = "unlock", 10, 600
        elif route == "/contacto/enviar":
            action, limit, period_seconds = "contact", 5, 3600
        elif route in {"/auth/admin-2fa/verify", "/auth/admin-2fa/setup"} or route.startswith("/auth/admin-passkeys/"):
            action, limit, period_seconds = "mfa", 8, 600

        if action:
            ip = str(request.remote_addr or "unknown")[:64]
            try:
                admitted = reserve_auth_attempt(ip, action, limit, period_seconds)
            except (SQLAlchemyError, RateLimiterUnavailable):
                # Never admit a protected request if its reservation failed.
                app.logger.warning("Authentication rate limiter unavailable.")
                abort(503, description="Request temporarily unavailable. Please try again later.")
            if not admitted:
                abort(429, description="Too many requests. Please try again later.")

        # A session-authenticated JSON mutation must prove that it originated
        # in this same browser session; application/json alone is NOT a CSRF
        # defense for same-site subdomains or future relaxed CORS policies.
        if request.is_json:
            from urllib.parse import urlsplit
            origin = request.headers.get("Origin", "")
            if origin:
                parsed = urlsplit(origin)
                host = (request.host or "").split(":", 1)[0].casefold()
                secure = bool(app.config.get("SESSION_COOKIE_SECURE"))
                if (parsed.hostname or "").casefold() != host or (
                    secure and parsed.scheme != "https"
                ):
                    abort(403, description="Cross-origin JSON request rejected.")
            if current_user.is_authenticated:
                expected = session.get("csrf_token")
                supplied = request.headers.get("X-CSRF-Token")
                if not expected or not supplied or not hmac.compare_digest(str(expected), str(supplied)):
                    abort(400, description="CSRF token required for authenticated JSON requests.")
        else:
            expected = session.get("csrf_token")
            supplied = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
            if not expected or not supplied or not hmac.compare_digest(str(expected), str(supplied)):
                abort(400, description="Security token missing or invalid. Refresh the page.")

    @app.after_request
    def add_web_security_headers(response):
        """Protect private pages, signed QR links and login forms."""
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if not request.path.startswith("/static/"):
            # Dynamic responses may contain account data, signed credentials or
            # private photographs. Enforce both private and no-store centrally
            # instead of discarding the private directive set by photo routes.
            response.headers["Cache-Control"] = "private, no-store, max-age=0"
            response.headers["Pragma"] = "no-cache"
        response.headers.setdefault("Content-Security-Policy",
                                   "frame-ancestors 'none'; base-uri 'self'; object-src 'none'; form-action 'self'")
        response.headers.setdefault("Permissions-Policy",
                                   "camera=(self), microphone=(), geolocation=()")
        if app.config.get("SESSION_COOKIE_SECURE"):
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        return response

    @app.route("/api/access-control/live", methods=["GET"])
    @login_required
    def live_personal_access_history():
        """Read-only status and history scoped to the authenticated owner."""
        from datetime import datetime
        from app.services.access_log_service import (
            get_user_current_access_status, build_access_table_rows,
            build_personal_access_events, count_personal_access_events,
            get_member_self_report_status,
        )
        if not current_user.is_active_user or current_user.role not in {
            "estudiante", "docente", "personal", "administrativo"
        }:
            abort(403)
        date_text = request.args.get("date", "").strip()
        try:
            selected_date = datetime.strptime(date_text, "%m/%d/%Y").date() if date_text else None
        except ValueError:
            abort(400)
        # The filter affects history only, never the current campus status.
        # Do not silently truncate the table when polling replaces server HTML.
        events = build_personal_access_events(current_user, selected_date=selected_date)
        response = jsonify({
            "status": get_user_current_access_status(current_user.id),
            "records": build_access_table_rows(current_user)[:50],
            "events": events,
            "event_counts": count_personal_access_events(events),
            "name": f"{current_user.first_name} {current_user.last_name}".strip(),
            "username": current_user.username,
            "user_id_code": current_user.user_id_code or "—",
            "self_report_status": get_member_self_report_status(current_user.id)
                if current_user.role in {"estudiante", "docente", "personal"} else None,
        })
        response.headers["Cache-Control"] = "private, no-store, max-age=0"
        return response

    @app.route("/avisos", methods=["GET"])
    @login_required
    def notice_inbox():
        """Role-scoped notification inbox with persistent read state."""
        from .services.university_notice_service import (
            can_access_inbox, inbox_page, unread_notice_count
        )
        if not can_access_inbox(current_user):
            abort(403)
        base = {
            "estudiante": "student_base.html",
            "docente": "professor_base.html",
            "personal": "personal_base.html",
            "administrativo": "admin_base.html",
            "visitante": "credential_visitor_base.html",
        }[current_user.role]
        page = request.args.get("page", 1, type=int) or 1
        pagination, read_ids = inbox_page(current_user, page=max(1, page))
        return render_template(
            "university_notice_inbox.html",
            inbox_base=base, active_page="avisos",
            notice_page=pagination, read_notice_ids=read_ids,
            notice_unread_count=unread_notice_count(current_user),
        )

    @app.route("/avisos/<int:notice_id>/leer", methods=["POST"])
    @login_required
    def mark_university_notice_read(notice_id):
        """An authenticated recipient can mark only their own notice as read."""
        from .services.university_notice_service import (
            can_access_inbox, mark_notice_read
        )
        if not can_access_inbox(current_user):
            abort(403)
        if not mark_notice_read(current_user, notice_id):
            abort(404)
        page = max(1, request.form.get("page", 1, type=int) or 1)
        return redirect(url_for("notice_inbox", page=page))

    @app.route("/avisos/leer-todos", methods=["POST"])
    @login_required
    def mark_all_university_notices_read():
        from .services.university_notice_service import (
            can_access_inbox, mark_all_notices_read
        )
        if not can_access_inbox(current_user):
            abort(403)
        mark_all_notices_read(current_user)
        return redirect(url_for("notice_inbox"))

    @app.route("/contacto/enviar", methods=["POST"])
    def submit_public_contact():
        """Receive public contact/bug reports in the administrator inbox.

        CSRF, request-size limits and IP rate limits run in before_request.
        Messages are stored before any success is shown.
        """
        import re
        from datetime import datetime
        from .models.contact_message_model import ContactMessage

        language = session.get("language", "es")
        es = language != "en"
        name = str(request.form.get("name", "")).strip()
        email = str(request.form.get("email", "")).strip().lower()
        category = str(request.form.get("category", "")).strip().lower()
        body = str(request.form.get("message", "")).strip()
        values = {"name": name, "email": email, "category": category, "message": body}

        # A hidden honeypot reduces automated spam without saving it.
        if request.form.get("website", "").strip():
            session["contact_sent"] = True
            return redirect(url_for("home") + "#contacto", code=303)

        error = None
        if not 2 <= len(name) <= 100:
            error = "Introduce un nombre de 2 a 100 caracteres." if es else "Enter a name between 2 and 100 characters."
        elif not 5 <= len(email) <= 160 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
            error = "Introduce un correo electrónico válido." if es else "Enter a valid email address."
        elif category not in {"consulta", "soporte", "error", "sugerencia"}:
            error = "Selecciona un motivo de contacto." if es else "Choose a contact reason."
        elif not 10 <= len(body) <= 3000:
            error = "El mensaje debe contener entre 10 y 3000 caracteres." if es else "Message must be between 10 and 3000 characters."
        if error:
            return render_template(
                "public_landing.html", landing_lang=language, es=es,
                year=datetime.now().year, contact_error=error,
                contact_values=values,
            ), 400

        try:
            db.session.add(ContactMessage(name=name, email=email, category=category, body=body))
            db.session.commit()
        except Exception:
            db.session.rollback()
            app.logger.exception("Unable to store public contact request")
            return render_template(
                "public_landing.html", landing_lang=language, es=es,
                year=datetime.now().year,
                contact_error=("No se pudo guardar el mensaje. Inténtalo más tarde." if es
                               else "Unable to save your message. Please try again later."),
                contact_values=values,
            ), 503

        # Optional additional delivery to the site's SMTP inbox. The record
        # was already committed; an email failure must never lose a report.
        if (app.config.get("MAIL_USERNAME") and app.config.get("MAIL_PASSWORD")
                and app.config.get("CONTACT_NOTIFY_EMAIL")):
            try:
                from .services.email_service import send_email
                category_name = {
                    "consulta": "Consulta", "soporte": "Soporte",
                    "error": "Reporte de error", "sugerencia": "Sugerencia",
                }[category]
                subject = f"UniTrack - {category_name} recibida"
                notification = (
                    f"Tipo: {category_name}\n"
                    f"De: {name}\nCorreo: {email}\n\n"
                    f"Mensaje:\n{body}\n\n"
                    "Mensaje disponible en la bandeja privada del administrador."
                )
                send_email(app.config["CONTACT_NOTIFY_EMAIL"], subject, notification)
            except Exception:
                app.logger.exception("Contact message stored, but SMTP notification failed")

        session["contact_sent"] = True
        return redirect(url_for("home") + "#contacto", code=303)

    # ✅ PUBLIC LANDING → EXISTING AUTHENTICATION PAGES
    @app.route("/favicon.ico", methods=["GET"])
    def favicon():
        """Serve only the public UniTrack logo for legacy browser favicon requests."""
        return app.send_static_file("img/unitrack_logo.png")

    @app.route("/", methods=["GET"])
    def home():
        """Public welcome page; login/register routes keep their current UI and flow."""
        from datetime import datetime
        requested_lang = (request.args.get("lang") or "").strip().lower()
        if requested_lang in {"es", "en"}:
            session["language"] = requested_lang
        elif session.get("language") not in {"es", "en"}:
            session["language"] = "es"
        language = session["language"]
        return render_template(
            "public_landing.html",
            landing_lang=language,
            es=(language == "es"),
            year=datetime.now().year,
            contact_sent=session.pop("contact_sent", False),
        )

    return app