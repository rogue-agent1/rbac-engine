#!/usr/bin/env python3
"""Role-Based Access Control (RBAC) engine."""
import sys

class Permission:
    def __init__(self, resource, action): self.resource, self.action = resource, action
    def __eq__(self, o): return isinstance(o, Permission) and self.resource == o.resource and self.action == o.action
    def __hash__(self): return hash((self.resource, self.action))
    def __repr__(self): return f"{self.action}:{self.resource}"

class Role:
    def __init__(self, name, permissions=None, parents=None):
        self.name = name; self.permissions = set(permissions or []); self.parents = parents or []
    def all_permissions(self):
        perms = set(self.permissions)
        for p in self.parents: perms |= p.all_permissions()
        return perms

class RBAC:
    def __init__(self): self.users = {}; self.roles = {}
    def add_role(self, role): self.roles[role.name] = role
    def assign_role(self, user, role_name):
        self.users.setdefault(user, set()).add(role_name)
    def revoke_role(self, user, role_name):
        self.users.get(user, set()).discard(role_name)
    def check(self, user, resource, action):
        perm = Permission(resource, action)
        for role_name in self.users.get(user, set()):
            role = self.roles.get(role_name)
            if role and perm in role.all_permissions(): return True
        return False
    def user_permissions(self, user):
        perms = set()
        for rn in self.users.get(user, set()):
            role = self.roles.get(rn)
            if role: perms |= role.all_permissions()
        return perms

def main():
    if len(sys.argv) < 2: print("Usage: rbac_engine.py <demo|test>"); return
    if sys.argv[1] == "test":
        rbac = RBAC()
        viewer = Role("viewer", [Permission("doc", "read")])
        editor = Role("editor", [Permission("doc", "write")], parents=[viewer])
        admin = Role("admin", [Permission("doc", "delete"), Permission("user", "manage")], parents=[editor])
        rbac.add_role(viewer); rbac.add_role(editor); rbac.add_role(admin)
        rbac.assign_role("alice", "viewer"); rbac.assign_role("bob", "editor"); rbac.assign_role("carol", "admin")
        assert rbac.check("alice", "doc", "read"); assert not rbac.check("alice", "doc", "write")
        assert rbac.check("bob", "doc", "read"); assert rbac.check("bob", "doc", "write")
        assert not rbac.check("bob", "doc", "delete")
        assert rbac.check("carol", "doc", "delete"); assert rbac.check("carol", "doc", "read")
        assert rbac.check("carol", "user", "manage")
        assert not rbac.check("nobody", "doc", "read")
        rbac.revoke_role("alice", "viewer"); assert not rbac.check("alice", "doc", "read")
        perms = rbac.user_permissions("carol"); assert len(perms) == 4
        print("All tests passed!")
    else:
        rbac = RBAC(); rbac.add_role(Role("admin", [Permission("*", "*")]))
        rbac.assign_role("root", "admin")
        print(f"root can read files: {rbac.check('root', '*', '*')}")

if __name__ == "__main__": main()
