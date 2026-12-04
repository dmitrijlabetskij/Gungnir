use crate::{ExitConfig, config_dir, effective_uid, read_private_file_as, secure_write};
use std::{fs, io};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Auto,
    SingBox,
    Xray,
}

impl Engine {
    pub fn parse(name: &str) -> Result<Self, String> {
        match name {
            "auto" => Ok(Self::Auto),
            "sing-box" => Ok(Self::SingBox),
            "xray" => Ok(Self::Xray),
            _ => Err("выберите auto, sing-box или xray".into()),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::SingBox => "sing-box",
            Self::Xray => "xray",
        }
    }

    pub fn resolve(self, exit: &ExitConfig) -> Result<Self, String> {
        match (self, exit) {
            (Self::Auto, ExitConfig::Vless(v)) if v.transport == "xhttp" => Ok(Self::Xray),
            (Self::Auto, _) => Ok(Self::SingBox),
            (Self::SingBox, ExitConfig::Vless(v)) if v.transport == "xhttp" => {
                Err("для VLESS XHTTP выберите Xray или авто".into())
            }
            (Self::Xray, ExitConfig::Hysteria2(_)) => {
                Err("для Hysteria2 выберите sing-box или авто".into())
            }
            (Self::Xray, ExitConfig::Vless(v)) if v.transport == "http" => {
                Err("для VLESS type=http выберите sing-box или авто".into())
            }
            _ => Ok(self),
        }
    }

    pub fn load() -> Result<Self, String> {
        let path = config_dir().join("engine");
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                let bytes = read_private_file_as(&path, effective_uid())?;
                let value = std::str::from_utf8(&bytes).map_err(|_| "не удалось прочитать выбор ядра")?;
                Self::parse(value.trim())
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::Auto),
            Err(error) => Err(format!("не удалось прочитать выбор ядра: {error}")),
        }
    }

    pub fn save(self) -> Result<(), String> {
        secure_write(&config_dir().join("engine"), self.name().as_bytes())
    }
}
