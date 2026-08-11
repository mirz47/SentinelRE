# SentinelRE

SentinelRE is a native C++ reverse-engineering workspace for Windows PE binaries. The project is being built as a practical program-analysis environment rather than a simple hex viewer with a disassembler attached.

The current codebase focuses on PE loading, x86/x64 disassembly, recursive function discovery, cross-references, basic-block analysis and a dockable desktop interface. It is still under active development and is not intended to be a complete replacement for mature tools such as IDA or Ghidra.

**Languages:** [English](#english) · [Türkçe](#türkçe)

---

## English

### What SentinelRE can do today

- Load and validate Windows **PE32** and **PE32+** executables and DLLs.
- Parse section information, image base, entry point, imports and exports.
- Decode **x86 and x64** executable sections with Intel-style assembly output.
- Scan common **ASCII** and **UTF-16LE** strings.
- Parse x64 exception-directory / `.pdata` runtime-function ranges.
- Discover function candidates from:
  - the PE entry point,
  - exports,
  - `.pdata` runtime functions,
  - direct `CALL` targets,
  - conservative function-prologue heuristics,
  - manually selected function starts.
- Perform recursive control-flow traversal for discovered functions.
- Build basic blocks with predecessor and successor relationships.
- Track caller/callee relationships between discovered functions.
- Classify cross-references as `CALL`, `JMP`, `JCC`, `DATA`, `IMPORT`, `IMPORT_CALL` and `STRING`.
- Generate automatic analysis names such as `sub_`, `loc_`, `off_` and string-based names.
- Rename addresses manually and create functions from selected instruction boundaries.
- Re-run analysis without reopening the loaded binary.
- Navigate between addresses from the analysis views.
- Inspect PE overview, sections, imports, exports, strings, functions, names, basic blocks, XREFs, disassembly, hex data and analysis output.
- Use a dockable Dear ImGui workspace rendered with DirectX 11.

### Current scope and limitations

SentinelRE is still an early-stage project. A few parts are intentionally incomplete:

- Windows PE files are the only supported binary format at the moment.
- The disassembler first decodes executable sections linearly; recursive analysis then determines function ownership and control flow.
- Indirect jump-table and switch recovery is not implemented yet.
- User-created names and functions are currently kept in memory only.
- Basic-block graph data exists, but the current UI presents it as a table rather than a full visual graph.
- The debugger menu is a placeholder for future work.
- There is no decompiler or persistent IDB-like project database yet.

The longer-term architecture and planned analysis layers are documented in [`docs/ROADMAP_IDA_CLASS.md`](docs/ROADMAP_IDA_CLASS.md).

### Requirements

- Windows 10/11
- Visual Studio with the **Desktop development with C++** workload
- MSVC **v145** toolset
- Windows SDK 10.0 or newer
- Git, for downloading the third-party dependencies

The project uses C++20 and builds as a native x64 Windows application. CMake is not required.

### Getting the source

```bat
git clone https://github.com/mirz47/SentinelRE.git
cd SentinelRE
```

### Dependencies

Third-party source trees are intentionally not stored in this repository. Run the included setup script once:

```bat
setup_deps.bat
```

It downloads the versions currently used by the project:

- Dear ImGui `v1.92.9b-docking`
- Zydis `v4.1.1`
- Zycore, through the Zydis submodule

After that, open `SentinelRE.sln`, select `x64` with either `Debug` or `Release`, and build the solution.

Build output is written under:

```text
bin\x64\Debug\
bin\x64\Release\
```

### Basic controls

| Action | Shortcut |
| --- | --- |
| Open an EXE/DLL | `Ctrl+O` |
| Reanalyze | `Ctrl+R` |
| Create function at selection | `P` |
| Rename selected address | `N` |

Many address fields in the interface also support direct navigation by double-clicking them.

### Project structure

```text
src/app/          Application lifecycle and Windows entry point
src/core/         Binary file loading
src/formats/pe/   PE32 / PE32+ parsing
src/analysis/     Disassembly, strings and auto-analysis
src/model/        Shared analysis data models
src/ui/           Dear ImGui interface
docs/             Development notes and architecture roadmap
third_party/      Locally downloaded dependencies
```

### Contributing

SentinelRE is open to development and contributions. Bug reports, focused pull requests, analysis improvements and UI work are welcome.

If you want to contribute, please keep changes reasonably scoped and describe what was tested. Larger architectural changes are easier to review when they are discussed in an issue first.

### Thanks

SentinelRE currently relies on a small number of open-source projects:

- [Dear ImGui](https://github.com/ocornut/imgui) by Omar Cornut and contributors — immediate-mode UI and docking.
- [Zydis](https://github.com/zyantific/zydis) by the Zyan project — x86/x64 instruction decoding and formatting.
- [Zycore](https://github.com/zyantific/zycore-c) — core dependency used by Zydis.

These projects are distributed under the MIT License. Their own copyright and license notices remain applicable to their code.

### License

SentinelRE is released under the [MIT License](LICENSE).

Use the project only on software and systems you are authorized to inspect or analyze.

---

## Türkçe

### SentinelRE nedir?

SentinelRE, Windows PE dosyalarını incelemek için geliştirilen yerel bir C++ reverse-engineering çalışma ortamıdır. Projenin amacı yalnızca disassembler eklenmiş bir hex görüntüleyici oluşturmak değil; zamanla daha kapsamlı bir program analiz altyapısına dönüşebilecek temiz bir temel oluşturmaktır.

Mevcut sürüm PE yükleme, x86/x64 disassembly, fonksiyon keşfi, XREF analizi, basic block oluşturma ve masaüstü arayüzü üzerine yoğunlaşıyor. Proje aktif olarak geliştiriliyor ve şu aşamada IDA veya Ghidra gibi yıllardır geliştirilen araçların tam alternatifi olma iddiasında değil.

### Şu anda bulunan özellikler

- Windows **PE32** ve **PE32+** EXE/DLL dosyalarını yükleme ve doğrulama.
- Section bilgileri, image base, entry point, import ve export tablolarını ayrıştırma.
- **x86 ve x64** executable section'ları Intel sözdizimiyle disassemble etme.
- **ASCII** ve yaygın **UTF-16LE** string taraması.
- x64 exception directory / `.pdata` runtime-function aralıklarını okuma.
- Aşağıdaki kaynaklardan fonksiyon adayı çıkarma:
  - PE entry point,
  - export'lar,
  - `.pdata` runtime function kayıtları,
  - doğrudan `CALL` hedefleri,
  - kontrollü prologue sezgileri,
  - kullanıcı tarafından seçilen manuel fonksiyon başlangıçları.
- Bulunan fonksiyonlar üzerinde recursive control-flow analizi.
- Predecessor/successor ilişkileriyle basic block oluşturma.
- Fonksiyonlar arasında caller/callee ilişkilerini takip etme.
- XREF'leri `CALL`, `JMP`, `JCC`, `DATA`, `IMPORT`, `IMPORT_CALL` ve `STRING` olarak sınıflandırma.
- `sub_`, `loc_`, `off_` ve string tabanlı otomatik isimler üretme.
- Adresleri elle yeniden adlandırma ve seçilen instruction sınırında manuel fonksiyon oluşturma.
- Dosyayı yeniden açmadan analizi tekrar çalıştırma.
- Analiz pencereleri arasında adres tabanlı gezinme.
- PE overview, sections, imports, exports, strings, functions, names, basic blocks, XREF, disassembly, hex ve output pencereleri.
- DirectX 11 üzerinde çalışan dock edilebilir Dear ImGui arayüzü.

### Mevcut sınırlar

SentinelRE henüz erken geliştirme aşamasında. Şu noktalar planlı olarak tamamlanmış değil:

- Şimdilik yalnızca Windows PE formatı destekleniyor.
- Disassembler önce executable section'ları lineer olarak decode ediyor; recursive analiz daha sonra fonksiyon sahipliğini ve control flow'u belirliyor.
- Indirect jump table / switch recovery henüz bulunmuyor.
- Kullanıcının oluşturduğu isimler ve fonksiyonlar şu anda yalnızca bellekte tutuluyor.
- Basic block graph verisi mevcut olsa da arayüzde henüz tam görsel graph yerine tablo olarak gösteriliyor.
- Debugger menüsü ileride geliştirilecek bölüm için placeholder durumda.
- Decompiler ve kalıcı IDB benzeri proje veritabanı henüz bulunmuyor.

Daha uzun vadeli mimari planı [`docs/ROADMAP_IDA_CLASS.md`](docs/ROADMAP_IDA_CLASS.md) dosyasında bulunuyor.

### Gereksinimler

- Windows 10/11
- **Desktop development with C++** bileşenleri kurulu Visual Studio
- MSVC **v145** toolset
- Windows SDK 10.0 veya daha yeni bir sürüm
- Üçüncü parti bağımlılıkları indirmek için Git

Proje C++20 kullanır ve native x64 Windows uygulaması olarak derlenir. CMake gerekli değildir.

### Kaynak kodu indirme

```bat
git clone https://github.com/mirz47/SentinelRE.git
cd SentinelRE
```

### Bağımlılıkların kurulması

Üçüncü parti kaynak kodları repoya dahil edilmez. İlk kurulumda bir kez:

```bat
setup_deps.bat
```

çalıştırılması yeterlidir.

Script projenin kullandığı sürümleri indirir:

- Dear ImGui `v1.92.9b-docking`
- Zydis `v4.1.1`
- Zydis submodule'u üzerinden Zycore

Daha sonra `SentinelRE.sln` dosyasını Visual Studio ile açıp `x64` ve `Debug` veya `Release` seçerek projeyi derleyebilirsiniz.

Derleme çıktıları:

```text
bin\x64\Debug\
bin\x64\Release\
```

### Kısayollar

| İşlem | Kısayol |
| --- | --- |
| EXE/DLL aç | `Ctrl+O` |
| Analizi yeniden çalıştır | `Ctrl+R` |
| Seçili adreste fonksiyon oluştur | `P` |
| Seçili adresi yeniden adlandır | `N` |

Arayüzdeki birçok adres alanında çift tıklayarak doğrudan ilgili adrese geçilebilir.

### Proje yapısı

```text
src/app/          Uygulama yaşam döngüsü ve Windows entry point
src/core/         Binary dosya yükleme
src/formats/pe/   PE32 / PE32+ ayrıştırma
src/analysis/     Disassembly, string tarama ve otomatik analiz
src/model/        Ortak analiz veri modelleri
src/ui/           Dear ImGui arayüzü
docs/             Geliştirme notları ve mimari yol haritası
third_party/      Lokal olarak indirilen bağımlılıklar
```

### Katkıda bulunma

SentinelRE geliştirilmeye ve katkıya açıktır. Hata bildirimleri, odaklı pull request'ler, analiz iyileştirmeleri ve arayüz geliştirmeleri memnuniyetle karşılanır.

Değişiklik gönderirken neyin değiştiğini ve nasıl test edildiğini kısaca belirtmek incelemeyi kolaylaştırır. Büyük mimari değişikliklerin önce issue üzerinden konuşulması tercih edilir.

### Teşekkürler

SentinelRE şu açık kaynak projelerden yararlanıyor:

- [Dear ImGui](https://github.com/ocornut/imgui) — arayüz ve docking altyapısı.
- [Zydis](https://github.com/zyantific/zydis) — x86/x64 instruction decoding ve formatting.
- [Zycore](https://github.com/zyantific/zycore-c) — Zydis tarafından kullanılan temel bağımlılık.

Bu projeler MIT lisansı altında dağıtılmaktadır. Kendi kaynak kodlarına ait telif ve lisans bildirimleri geçerliliğini korur.

### Lisans

SentinelRE [MIT Lisansı](LICENSE) altında yayınlanmaktadır.

Projeyi yalnızca inceleme veya analiz yapma yetkinizin bulunduğu yazılım ve sistemlerde kullanın.
