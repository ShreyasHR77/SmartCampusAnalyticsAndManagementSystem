"""Authentication user model and password helpers."""

from flask_login import UserMixin
from flask_bcrypt import Bcrypt

bcrypt = Bcrypt()


class CampusUser(UserMixin):
    def __init__(self, user_id, full_name, email, role, is_active=True):
        self.id = int(user_id)
        self.full_name = full_name
        self.email = email
        self.role = role
        self._is_active = bool(is_active)

    @property
    def is_active(self):
        return self._is_active

    @staticmethod
    def verify_password(password, password_hash):
        if not password_hash or password_hash == "DEMO_ONLY_CHANGE_ME":
            return False
        return bcrypt.check_password_hash(password_hash, password)
