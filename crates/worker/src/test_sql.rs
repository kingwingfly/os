//! In-memory SQLite for native tests of the same statements and row decoders used by workerd.
use serde_json::{Map, Value, json};
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::{ptr, slice};
use worker::SqlStorageValue;

#[link(name = "sqlite3")]
unsafe extern "C" {
    fn sqlite3_open(name: *const c_char, db: *mut *mut c_void) -> c_int;
    fn sqlite3_close(db: *mut c_void) -> c_int;
    fn sqlite3_errmsg(db: *mut c_void) -> *const c_char;
    fn sqlite3_prepare_v2(
        db: *mut c_void,
        sql: *const c_char,
        len: c_int,
        stmt: *mut *mut c_void,
        tail: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_finalize(stmt: *mut c_void) -> c_int;
    fn sqlite3_bind_null(stmt: *mut c_void, i: c_int) -> c_int;
    fn sqlite3_bind_int64(stmt: *mut c_void, i: c_int, n: i64) -> c_int;
    fn sqlite3_bind_double(stmt: *mut c_void, i: c_int, n: f64) -> c_int;
    fn sqlite3_bind_text(
        stmt: *mut c_void,
        i: c_int,
        s: *const c_char,
        len: c_int,
        destructor: Option<unsafe extern "C" fn(*mut c_void)>,
    ) -> c_int;
    fn sqlite3_step(stmt: *mut c_void) -> c_int;
    fn sqlite3_column_count(stmt: *mut c_void) -> c_int;
    fn sqlite3_column_name(stmt: *mut c_void, i: c_int) -> *const c_char;
    fn sqlite3_column_type(stmt: *mut c_void, i: c_int) -> c_int;
    fn sqlite3_column_int64(stmt: *mut c_void, i: c_int) -> i64;
    fn sqlite3_column_double(stmt: *mut c_void, i: c_int) -> f64;
    fn sqlite3_column_text(stmt: *mut c_void, i: c_int) -> *const u8;
    fn sqlite3_column_bytes(stmt: *mut c_void, i: c_int) -> c_int;
}

pub struct Connection(*mut c_void);
struct Statement(*mut c_void);
impl Drop for Statement {
    fn drop(&mut self) {
        unsafe {
            sqlite3_finalize(self.0);
        }
    }
}
impl Drop for Connection {
    fn drop(&mut self) {
        unsafe {
            sqlite3_close(self.0);
        }
    }
}
impl Connection {
    pub fn new() -> Self {
        let mut db = ptr::null_mut();
        assert_eq!(unsafe { sqlite3_open(c":memory:".as_ptr(), &mut db) }, 0);
        Self(db)
    }

    pub fn query(&self, sql: &str, args: &[SqlStorageValue]) -> Vec<Value> {
        let sql = CString::new(sql).unwrap();
        // The connection owns the statement. Bound strings borrow args until Statement drops.
        // Copy column values before stepping or finalizing, as required by SQLite.
        unsafe {
            let check = |rc| {
                assert_eq!(
                    rc,
                    0,
                    "{:?} in {:?}",
                    CStr::from_ptr(sqlite3_errmsg(self.0)),
                    sql
                )
            };
            let mut raw = ptr::null_mut();
            check(sqlite3_prepare_v2(
                self.0,
                sql.as_ptr(),
                -1,
                &mut raw,
                ptr::null_mut(),
            ));
            let stmt = Statement(raw);
            for (i, arg) in args.iter().enumerate() {
                let i = i as c_int + 1;
                check(match arg {
                    SqlStorageValue::Null => sqlite3_bind_null(raw, i),
                    SqlStorageValue::Boolean(v) => sqlite3_bind_int64(raw, i, i64::from(*v)),
                    SqlStorageValue::Integer(v) => sqlite3_bind_int64(raw, i, *v),
                    SqlStorageValue::Float(v) => sqlite3_bind_double(raw, i, *v),
                    SqlStorageValue::String(s) => sqlite3_bind_text(
                        raw,
                        i,
                        s.as_ptr().cast(),
                        s.len().try_into().unwrap(),
                        None,
                    ),
                    SqlStorageValue::Blob(_) => panic!("unexpected blob parameter"),
                });
            }
            let mut rows = Vec::new();
            loop {
                match sqlite3_step(stmt.0) {
                    100 => {
                        let mut row = Map::new();
                        for i in 0..sqlite3_column_count(raw) {
                            let name = CStr::from_ptr(sqlite3_column_name(raw, i))
                                .to_str()
                                .unwrap();
                            let value = match sqlite3_column_type(raw, i) {
                                1 => json!(sqlite3_column_int64(raw, i)),
                                2 => json!(sqlite3_column_double(raw, i)),
                                3 => {
                                    let text = sqlite3_column_text(raw, i);
                                    let n = sqlite3_column_bytes(raw, i) as usize;
                                    json!(
                                        std::str::from_utf8(slice::from_raw_parts(text, n))
                                            .unwrap()
                                    )
                                }
                                5 => Value::Null,
                                _ => panic!("unexpected SQLite column type"),
                            };
                            row.insert(name.to_owned(), value);
                        }
                        rows.push(Value::Object(row));
                    }
                    101 => return rows,
                    rc => check(rc),
                }
            }
        }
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
