//! In-memory SQLite for native tests of the same statements and row decoders used by workerd.
use rusqlite::types::{Value as SqlValue, ValueRef};
use serde_json::{Map, Value, json};
use worker::SqlStorageValue;

pub struct Connection(rusqlite::Connection);

impl Connection {
    pub fn new() -> Self {
        Self(rusqlite::Connection::open_in_memory().expect("open in-memory sqlite"))
    }

    pub fn query(&self, sql: &str, args: &[SqlStorageValue]) -> Vec<Value> {
        let mut stmt = self
            .0
            .prepare(sql)
            .unwrap_or_else(|e| panic!("{e} in {sql:?}"));
        let bound: Vec<SqlValue> = args
            .iter()
            .map(|arg| match arg {
                SqlStorageValue::Null => SqlValue::Null,
                SqlStorageValue::Boolean(v) => SqlValue::Integer(i64::from(*v)),
                SqlStorageValue::Integer(v) => SqlValue::Integer(*v),
                SqlStorageValue::Float(v) => SqlValue::Real(*v),
                SqlStorageValue::String(s) => SqlValue::Text(s.clone()),
                SqlStorageValue::Blob(_) => panic!("unexpected blob parameter"),
            })
            .collect();
        let col_names: Vec<String> = stmt.column_names().into_iter().map(str::to_owned).collect();
        let mut rows_cursor = stmt
            .query(rusqlite::params_from_iter(bound))
            .unwrap_or_else(|e| panic!("{e} in {sql:?}"));
        let mut rows = Vec::new();
        while let Some(r) = rows_cursor
            .next()
            .unwrap_or_else(|e| panic!("{e} in {sql:?}"))
        {
            let mut row = Map::with_capacity(col_names.len());
            for (i, name) in col_names.iter().enumerate() {
                let value = match r.get_ref(i).unwrap_or_else(|e| panic!("{e} in {sql:?}")) {
                    ValueRef::Integer(n) => json!(n),
                    ValueRef::Real(f) => json!(f),
                    ValueRef::Text(bytes) => json!(std::str::from_utf8(bytes).unwrap()),
                    ValueRef::Null => Value::Null,
                    ValueRef::Blob(_) => panic!("unexpected SQLite column type"),
                };
                row.insert(name.clone(), value);
            }
            rows.push(Value::Object(row));
        }
        rows
    }
}

pub fn user(db: &mut crate::db::Db, uid: u32, name: &str) {
    use os_core::permissions::{Store, User};
    db.set_user(
        name,
        &User {
            id: uid,
            group: uid,
            groups: Default::default(),
            home: format!("/home/{name}"),
            locked: false,
            salt: "salt".into(),
            hash: "hash".into(),
        },
    );
}

pub fn browser(db: &mut crate::db::Db, uid: u32, scope: &abi::auth_v2::RemoteScope) {
    use crate::db::{int, text};
    let now = crate::auth::now();
    db.run(
        "INSERT OR REPLACE INTO sessions(key, uid, expires, sudo_until) VALUES('sid', ?, ?, 0)",
        vec![int(uid), int(now + 300)],
    );
    let placement = json!({"kind":"browser","instance_id":"inst","cgroup":"/","scope":scope,"pin_provenance_v2":true});
    db.run("INSERT OR REPLACE INTO credentials(token,ns,pid,uid,gid,groups,umask,started,owner,expires,placement,cloud_access) VALUES(?,'session.sid',0,?,?,'[]',18,?,'lineage',?,?,1)",
        vec![text(&crate::auth::token_hash("secret")),int(uid),int(uid),int(now),int(now+300),text(&placement.to_string())]);
}

pub fn enrolled_node(db: &mut crate::db::Db, uid: u32) {
    use crate::db::{int, text};
    let now = crate::auth::now();
    let mut scope = abi::auth_v2::RemoteScope::node_ceiling("node-a");
    scope.relay = true;
    let placement = json!({"kind":"node","instance_id":"inst","enrollment_id":"enrolled","node_id":"node-a",
        "cluster":"default","cgroup":"/services/kubelet","scope":scope,"pin_provenance_v2":true});
    db.run("INSERT INTO credentials(token,ns,pid,uid,gid,groups,umask,started,owner,expires,placement,cloud_access) VALUES(?,'node.enrolled',0,?,?,'[]',18,?,'node-owner',?,?,0)",
        vec![text(&crate::auth::token_hash("node-token")),int(uid),int(uid),int(now),int(now+300),text(&placement.to_string())]);
}
