//! The memory of the persistent collections (`IP`, `SESSION`, ...): a
//! shared memory zone of nginx, `modsecurity_collections_zone`.
//!
//! nginx gives the zone of a configuration to the next one when it has the
//! same size, so what the rules count outlives a reload, and not a restart.
//! The records in it, and what happens to those of a worker that is killed,
//! are the engine's ([`modsecurity::Zone`]).

use core::ffi::{c_char, c_void};
use core::ptr;
use core::sync::atomic::AtomicU32;

use modsecurity::Zone;
use nginx_sys::{
    NGX_ERROR, NGX_LOG_EMERG, NGX_OK, ngx_command_t, ngx_conf_t, ngx_cycle_t, ngx_http_conf_ctx_t, ngx_http_module,
    ngx_int_t, ngx_pagesize, ngx_parse_size, ngx_shared_memory_add, ngx_shm_zone_t, ngx_slab_alloc, ngx_slab_pool_t,
    ngx_uint_t,
};

use crate::context::MainConf;
use crate::module::{
    NGX_CONF_ERROR, NGX_CONF_OK, arg, conf_catch_panic, conf_main_conf, ngx_http_modsecurity_module, pool_cstr,
};
use crate::nginx::{Log, bytes, ngx_string};

/// The size of the zone without a directive: a quarter of a million short
/// records. The system gives the memory as it is used.
const DEFAULT_SIZE: usize = 32 << 20;
/// The least size, which leaves [`Zone::SMALLEST`] beside what nginx itself
/// keeps in a zone.
const LEAST_SIZE: usize = 1 << 20;

/// Where the persistent collections are.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Collections {
    /// In a zone of this many bytes.
    Zone(usize),
    /// In the file of the engine (`SecDataDir`).
    File,
}

impl Default for Collections {
    fn default() -> Self {
        Collections::Zone(DEFAULT_SIZE)
    }
}

/// `modsecurity_collections_zone <size> | off`
pub unsafe extern "C" fn ngx_conf_set_collections_zone(
    cf: *mut ngx_conf_t,
    _cmd: *mut ngx_command_t,
    _conf: *mut c_void,
) -> *mut c_char {
    // SAFETY: nginx calls the setter with a valid configuration and one
    // argument, in the http block.
    unsafe {
        conf_catch_panic(cf, "modsecurity_collections_zone", NGX_CONF_ERROR, || {
            let main = &mut *(conf_main_conf(cf, ptr::addr_of!(ngx_http_modsecurity_module)) as *mut MainConf);
            if main.collections.is_some() {
                return pool_cstr((*cf).pool, "is duplicate");
            }
            let mut size = *arg(cf, 1);
            main.collections = Some(if bytes(&size) == b"off" {
                Collections::File
            } else {
                match usize::try_from(ngx_parse_size(&mut size)) {
                    Ok(size) if size >= LEAST_SIZE => Collections::Zone(size),
                    Ok(_) => return pool_cstr((*cf).pool, "needs a size of 1m or more"),
                    Err(_) => return pool_cstr((*cf).pool, "takes a size (32m) or \"off\""),
                }
            });
            NGX_CONF_OK
        })
    }
}

/// Asks nginx for the zone, when some location uses the rules and the
/// collections are not in a file. `false`: nginx refused, and logged why.
///
/// # Safety
/// `cf` must be the http configuration, whose locations are merged, and
/// `main` the module's.
pub unsafe fn add_zone(cf: *mut ngx_conf_t, main: *mut MainConf) -> bool {
    // SAFETY: per the contract; nginx copies the name, and the main
    // configuration lives as long as the zone's structure.
    unsafe {
        let Collections::Zone(size) = (*main).collections.unwrap_or_default() else { return true };
        if !(*main).enabled {
            return true;
        }
        let mut name = ngx_string(c"modsecurity_collections");
        let tag = ptr::addr_of_mut!(ngx_http_modsecurity_module) as *mut c_void;
        let zone = ngx_shared_memory_add(cf, &mut name, size, tag);
        if zone.is_null() {
            return false;
        }
        (*zone).init = Some(init_zone);
        (*zone).data = main as *mut c_void;
        true
    }
}

/// The memory of a zone is there: a new one, or the one the configuration
/// before this one had.
unsafe extern "C" fn init_zone(shm_zone: *mut ngx_shm_zone_t, _old: *mut c_void) -> ngx_int_t {
    // SAFETY: nginx calls this in the process that reads the configuration,
    // before requests use it, with the zone `add_zone` made: nothing else
    // uses the main configuration.
    unsafe {
        let main = &mut *((*shm_zone).data as *mut MainConf);
        let Some(zone) = zone_in((*shm_zone).shm.addr as *mut ngx_slab_pool_t) else {
            let text = b"modsecurity_collections_zone: the zone has no room for the collections";
            Log::new((*shm_zone).shm.log).error(NGX_LOG_EMERG as ngx_uint_t, text);
            return NGX_ERROR as ngx_int_t;
        };
        main.modsec.keep_collections_in(zone);
        main.zone = Some(zone);
        NGX_OK as ngx_int_t
    }
}

/// The zone in the memory that `pool` manages: all of it.
///
/// # Safety
/// `pool` must be the pool of a zone that only this module uses.
unsafe fn zone_in(pool: *mut ngx_slab_pool_t) -> Option<Zone> {
    // SAFETY: the pool allocates its free pages, which are contiguous in one
    // that is new, once. What is after their start is ours to the end of
    // the pool: it has no other pages to give. It is aligned to a page.
    // Every process has the zone at the same address, as long as it has a
    // configuration that uses it, and all use it as atomics. ('static: as
    // the instance of the engine is for a transaction, see `Ctx::new`.)
    unsafe {
        if (*pool).data.is_null() {
            let start = ngx_slab_alloc(pool, (*pool).pfree * ngx_pagesize) as *mut u8;
            if start.is_null() {
                return None;
            }
            // The system gives zeros. Not an nginx that fills what it
            // allocates, to find errors (NGX_DEBUG_MALLOC).
            if *start != 0 {
                ptr::write_bytes(start, 0, (*pool).end.offset_from(start) as usize);
            }
            (*pool).data = start as *mut c_void;
        }
        let start = (*pool).data as *const AtomicU32;
        let len = (*pool).end.offset_from((*pool).data as *mut u8) as usize;
        Zone::new(core::slice::from_raw_parts(start, len / size_of::<AtomicU32>()))
    }
}

/// `init_process`: a worker starts, maybe in the place of one that was
/// killed while it changed a record.
pub unsafe extern "C" fn init_process(cycle: *mut ngx_cycle_t) -> ngx_int_t {
    // SAFETY: the cycle of a process that starts: its configuration is
    // complete. A configuration without an http block has no context.
    unsafe {
        let http = *(*cycle).conf_ctx.add(ngx_http_module.index) as *mut ngx_http_conf_ctx_t;
        if !http.is_null() {
            let main = *(*http).main_conf.add((*ptr::addr_of!(ngx_http_modsecurity_module)).ctx_index);
            if let Some(zone) = (main as *const MainConf).as_ref().and_then(|main| main.zone) {
                zone.recover();
            }
        }
    }
    NGX_OK as ngx_int_t
}
