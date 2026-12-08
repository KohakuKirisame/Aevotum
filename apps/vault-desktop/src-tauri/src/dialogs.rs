//! Local native file selectors with fixed formats and captions.
use crate::{custody::Slot, workspace::Kind};
use serde::Deserialize;
#[cfg(any(target_os = "macos", target_os = "windows"))]
use std::path::PathBuf;

#[derive(Clone, Copy, Debug)]
pub enum Dialog {
    Input(Kind),
    Checkpoint,
    WalletPin,
    WalletProof,
    Report,
    CustodyInput(Slot),
    CustodyOutput(&'static str, &'static str),
}

macro_rules! locales {
    ($( $name:ident => $tag:literal ),* $(,)?) => {
        #[derive(Clone, Copy, Debug, Default, Deserialize)]
        pub enum Language {
            #[default]
            #[serde(rename="en")]
            English,
            $(#[serde(rename=$tag)] $name,)*
        }
        #[cfg(any(target_os="macos",target_os="windows"))]
        impl Language {
            pub(crate) fn label(self, key: &str) -> &'static str {
                use std::sync::LazyLock;
                let data=match self {
                    Self::English => {
                        static C:LazyLock<serde_json::Value>=LazyLock::new(|| serde_json::from_str(include_str!("../../src/locales/en.json")).expect("packaged English catalog"));
                        &*C
                    }
                    $(Self::$name => {
                        static C:LazyLock<serde_json::Value>=LazyLock::new(||serde_json::from_str(include_str!(concat!("../../src/locales/",$tag,".json"))).expect("packaged language catalog"));
                        &*C
                    },)*
                };
                let (group,field)=key.split_once('.').expect("static message key");
                data[group][field].as_str().expect("verified catalog entry")
            }

            pub(crate) fn review(self,source:&str)->String{
                use crate::review_copy::{lines,Part};
                lines(source).into_iter().map(|line|{
                    let mut out=String::new();
                    for part in line {
                        match part {
                            Part::Label{label}=>out.push_str(self.label(label)),
                            Part::Text(value)=>{
                                if matches!(self,Self::Arabic) && value.len()>=16 && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"-:".contains(&b)) {
                                    out.push('\u{2066}');out.push_str(&value);out.push('\u{2069}');
                                }else{out.push_str(&value);}
                            }
                        }
                    }
                    out
                }).collect::<Vec<_>>().join("\n")
            }
        }
    }
}
locales! {
    Simplified=>"zh-Hans", Traditional=>"zh-Hant", French=>"fr", German=>"de", Russian=>"ru",
    Japanese=>"ja", Arabic=>"ar", Spanish=>"es", Korean=>"ko", Dutch=>"nl", Danish=>"da",
    Norwegian=>"nb", Swedish=>"sv", Finnish=>"fi", Italian=>"it", Ukrainian=>"uk",
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
pub fn pick(dialog: Dialog, lang: Language) -> Option<PathBuf> {
    let chooser = rfd::FileDialog::new();
    match dialog {
        Dialog::WalletPin => chooser
            .set_title(lang.label("native.walletPin"))
            .add_filter(lang.label("native.checkpointFile"), &["json"])
            .pick_file(),
        Dialog::WalletProof => chooser
            .set_title(lang.label("native.walletProof"))
            .add_filter(lang.label("native.accountProof"), &["avproof"])
            .pick_file(),
        Dialog::CustodyInput(slot) => chooser
            .set_title(lang.label("native.custodyInput"))
            .add_filter("Aevotum", &[slot.extension()])
            .pick_file(),
        Dialog::CustodyOutput(extension, name) => chooser
            .set_title(lang.label("native.saveFile"))
            .add_filter("Aevotum", &[extension])
            .set_file_name(name)
            .save_file(),
        Dialog::Input(kind) => chooser
            .set_title(lang.label("native.inputFile"))
            .add_filter(lang.label("native.aevotumFile"), &[kind.extension()])
            .pick_file(),
        Dialog::Checkpoint => chooser
            .set_title(lang.label("native.checkpoint"))
            .add_filter(lang.label("native.checkpointFile"), &["json"])
            .pick_file(),
        Dialog::Report => chooser
            .set_title(lang.label("native.exportReport"))
            .add_filter(lang.label("native.jsonReport"), &["json"])
            .set_file_name("verification-report.json")
            .save_file(),
    }
}
