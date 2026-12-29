// SPDX-License-Identifier: GPL-3.0-or-later
//! Kartın sayfalara açılan yüzü. Site arayüzleri karta yalnızca `Guarded::access` ile ulaşır; izin denetimi atlanamaz.
use crate::token::TokenService;
use std::sync::Arc;

/// Sitenin kayıtlı izni; ikinci değer `true` ise kayıt yoksa kullanıcıya sorulur.
type Gate = Box<dyn Fn(&str, bool) -> Option<bool> + Send + Sync>;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Refused {
    /// Takılı kart yok; kullanıcıya soru sorulmaz.
    NoCard,
    Denied,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Refused::NoCard => "Takılı kart yok.",
            Refused::Denied => {
                "Bu sitenin e-imzanıza erişimine izin verilmedi. Hokka menüsündeki Siteler bölümünden izin verebilirsiniz."
            }
        })
    }
}

pub struct Guarded {
    service: Arc<TokenService>,
    gate: Gate,
}

impl Guarded {
    pub fn new(service: Arc<TokenService>, gate: impl Fn(&str, bool) -> Option<bool> + Send + Sync + 'static) -> Self {
        Guarded { service, gate: Box::new(gate) }
    }

    /// Kart yoksa sayfaya da "yok" denir: soru bekleyen site, takılan kartı izinsiz göremez.
    pub fn access(&self, origin: &str) -> Result<&TokenService, Refused> {
        let allowed = match (self.gate)(origin, false) {
            Some(answer) => answer,
            None if self.service.list_terminals().is_empty() => return Err(Refused::NoCard),
            None => (self.gate)(origin, true) == Some(true),
        };
        if allowed { Ok(&self.service) } else { Err(Refused::Denied) }
    }
}
