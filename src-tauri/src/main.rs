// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use tauri::Manager;
use tauri::State;
use std::sync::Mutex;

// --- Modules from your original project ---
mod config;
mod crypto;
mod error;
mod keystore;
mod storage;
mod vault;

// Represents the current unlocked state of the application.
// If Some, it holds the master encryption key. If None, the vault is locked.
struct AppState(Mutex<Option<[u8; 32]>>);

// --- Tauri Commands (Functions callable from JavaScript) ---

#[tauri::command]
fn check_setup_needed() -> Result<bool, String> {
    let config = config::Config::new().map_err(|e| e.to_string())?;
    Ok(config.master_password_hash.is_none())
}

#[tauri::command]
fn run_setup(password: String, state: State<'_, AppState>) -> Result<(), String> {
    let mut config = config::Config::new().map_err(|e| e.to_string())?;
    if config.master_password_hash.is_some() {
        return Err("Vault has already been set up.".into());
    }

    // Create the keystore and save the master password hash
    let path = keystore::keystore_path()?;
    keystore::create_key_vault(&password, &path, &mut config)?;

    // After setup, immediately unlock the vault
    let key = vault::Vault::get_encryption_key(&password, config.master_password_hash.as_ref().unwrap())?;
    *state.0.lock().unwrap() = Some(key);
    
    // Also create the default 'main' vault table in the database
    let db = storage::Database::new().map_err(|e| e.to_string())?;
    storage::Table::new(&db, Some("main".to_string())).map_err(|e| e.to_string())?;

    Ok(())
}

#[tauri::command]
fn unlock_vault(password: String, state: State<'_, AppState>) -> Result<(), String> {
    let config = config::Config::new().map_err(|e| e.to_string())?;
    let stored_hash = config.master_password_hash.ok_or("Vault not set up.")?;
    
    let key = vault::Vault::get_encryption_key(&password, &stored_hash)?;
    *state.0.lock().unwrap() = Some(key);
    Ok(())
}

#[tauri::command]
fn lock_vault(state: State<'_, AppState>) -> Result<(), String> {
    *state.0.lock().unwrap() = None;
    Ok(())
}

#[tauri::command]
fn get_all_entries(state: State<'_, AppState>) -> Result<Vec<storage::VaultEntry>, String> {
    // This is a protected command, ensure the vault is unlocked.
    if state.0.lock().unwrap().is_none() {
        return Err("Vault is locked.".into());
    }
    
    let db = storage::Database::new().map_err(|e| e.to_string())?;
    // For now, we hardcode the "main" vault. This could be extended later.
    let table = storage::Table::new(&db, Some("main".to_string())).map_err(|e| e.to_string())?;
    table.list(&db).map_err(|e| e.to_string())
}

#[tauri::command]
fn add_entry(platform: String, id: String, password: String, state: State<'_, AppState>) -> Result<(), String> {
    let key_guard = state.0.lock().unwrap();
    let key = key_guard.as_ref().ok_or("Vault is locked.")?;

    let id_and_password = format!("{}:{}", id, password);
    let db = storage::Database::new().map_err(|e| e.to_string())?;
    let table = storage::Table::new(&db, Some("main".to_string())).map_err(|e| e.to_string())?;
    
    table.add_entry_with_key(&db, key, platform, id_and_password);
    Ok(())
}

#[tauri::command]
fn get_password(platform: String, id: String, state: State<'_, AppState>) -> Result<String, String> {
    let key_guard = state.0.lock().unwrap();
    let key = key_guard.as_ref().ok_or("Vault is locked.")?;

    let db = storage::Database::new().map_err(|e| e.to_string())?;
    let table = storage::Table::new(&db, Some("main".to_string())).map_err(|e| e.to_string())?;
    
    // This function needs to be modified in storage.rs to RETURN the password string
    table.get_password_with_key_and_return(&db, key, platform, id).map_err(|e| e.to_string())
}

#[tauri::command]
fn remove_entry(platform: String, id: String, state: State<'_, AppState>) -> Result<(), String> {
     if state.0.lock().unwrap().is_none() {
        return Err("Vault is locked.".into());
    }

    let db = storage::Database::new().map_err(|e| e.to_string())?;
    let table = storage::Table::new(&db, Some("main".to_string())).map_err(|e| e.to_string())?;
    table.remove_entry(&db, platform, id);
    Ok(())
}

fn main() {
    tauri::Builder::default()
        .manage(AppState(Mutex::new(None))) // Initialize the locked state
        .invoke_handler(tauri::generate_handler![
            check_setup_needed,
            run_setup,
            unlock_vault,
            lock_vault,
            get_all_entries,
            add_entry,
            get_password,
            remove_entry
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

