# Razer Surround: felépítés (statikus elemzés)

Ez a dokumentum a feltöltött négy fájl **statikus** elemzéséből készült a reforge eszközeivel
(szövegek, importok, RTTI osztálynevek, dekompilált kapcsolati kód). Semmit nem futtattam belőlük.
Az állítások mellett ott a bizonyíték; ahol csak következtetés, azt jelzem.

| Fájl | Méret | SHA-256 | Fordítva | Aláíró |
|---|---|---|---|---|
| `RZSurroundService.exe` | 353 520 | `2ac7eab3…ba67b` | 2019-09-18 | Razer USA Ltd. |
| `RZSurroundApo.dll` | 7 594 672 | `58d8ace0…bfda` | 2019-09-18 | (GlobalSign időbélyeg) |
| `RZSurround.sys` | 172 208 | `635118d2…e6d187` | 2019-09-18 | (GlobalSign időbélyeg) |
| `RZTHXSpatial.sys` | 172 024 | `015adb5d…bebf40` | 2020-04-14 | (Symantec időbélyeg) |

## Röviden

Négy fájl három szerepben:

1. **Két kernel-driver, de egyetlen kód.** `RZSurround.sys` ("Razer Surround Driver Lite", belső név
   `RZVADLite.sys`) és `RZTHXSpatial.sys` ("THX Spatial", `RazerTHXSpatial.sys`) csak a fejlécben
   (aláírás, időbélyeg), a PDB-úton és a verziószövegekben különbözik: 16 583 bájt a fejléceknél,
   41 az `.rdata`-ban, 269 az `.rsrc`-ben. A kód- és adatszakaszok bájtra azonosak. Ugyanaz a
   virtuális hangkártya-driver, kétszer lefordítva más névvel.
2. **Egy felhasználói módú szolgáltatás** (`RZSurroundService.exe`, szolgáltatásnév `RzSndSrv`), ami
   a beállításokat őrzi és az APO-knak jelez.
3. **Egy hangfeldolgozó objektum (APO)** (`RZSurroundApo.dll`), ami a tényleges hangot dolgozza fel:
   itt van a térhatású (binaurális) renderelő.

## A driverek: a Microsoft SYSVAD mintája

Mindkét driver a Microsoft nyílt forráskódú **SYSVAD** (Virtual Audio Device) mintáján alapul.
Bizonyíték:

- PortCls miniportok: `PcInitializeAdapterDriver`, `PcAddAdapterDevice`, `PcNewPort`, `PcNewMiniport`,
  `PcRegisterSubdevice`, `PcRegisterPhysicalConnection`; KMDF kötés (`WdfVersionBind`, `.kmdfclassbind`).
- Alprodukt-nevek a SYSVAD-ból: `TopologySpeakerHeadphone`, `WaveSpeakerHeadphone`, `TopologyMicIn`,
  `WaveMicIn`, `TopologyBthHfpSpeaker`, `WaveBthHfpSpeaker`, `BthHfpWorkItemContext` és társai.
- A SYSVAD-ra jellemző `SAMPLE_IDENTIFIER{…}` erőforrás-szöveg és a "Speaker endpoint, EQ effect
  module, Movie mode" típusú módleírások.
- Nincs bennük hangfeldolgozás: a drivereknek nincsenek DSP-importjaik, csak a hangeszköz-váz.

Következmény: a driver-oldal **nem Razer-titok**, hanem egy nyilvános minta (MIT licenc) átnevezve
és aláírva. Ha virtuális hangeszköz kell, a Microsoft mintájából saját névvel és saját aláírással
elkészíthető, visszafejtés nélkül.

## A szolgáltatás

ATL-alapú COM helyi szerver és Windows-szolgáltatás (`CDysSrvModule`, `CDeviceMonitor`). Importok:
`StartServiceCtrlDispatcherW`, `CoRegisterClassObject`, `RegisterServiceCtrlHandlerW`, `SetEntriesInAclW`.

Amit csinál:

- **Eszközfigyelés:** "default device change detected...clearing audio sessions".
- **Hangmunkamenetek követése alkalmazásonként:** "AudSessionCreated called, PID=%d…",
  "AudioSessionStateChanged…", "AudioSessionTerminated…"; egy alkalmazás útvonalát és azonosítóját
  tárolja ("found saved settings for app at path, %s").
- **Beállítások:** a `HKLM\Software\RAZER\Surround\Settings` alatt:
  `\HP` (`Enabled`, `HPVirtAudDeviceId`, `HPVirtAudDeviceTag`, `HPVirtVolume`),
  `\Mic` (`Enabled`), `\Devices`, `\Apps`; plusz `EnableLogging`.
  Dekompilált kód igazolja: a `0x80000002` a `HKEY_LOCAL_MACHINE`, a `HP\Enabled` és `Mic\Enabled`
  DWORD, a `HPVirtAudDeviceId` karakterlánc.
- **Jelzés az APO-nak** névvel ellátott, rendszerszintű eseményekkel (`PulseEvent`), amelyekhez
  biztonsági leírót állít be:

  | Esemény | Valószínű jelentése (a névből és a használatból) |
  |---|---|
  | `Global\RazerHPStreamAPOEvent` | a fejhallgató-APO stream-beállítása változott |
  | `Global\RazerHPModeAPOEvent` | a fejhallgató-mód változott |
  | `Global\RazerMicModeAPOEvent` | a mikrofon-mód változott |
  | `Global\RazerAppNotifyEvent` | alkalmazás értesítése |
  | `Global\RazerAudSesNotifyEvent` | hangmunkamenet-változás |

- **COM-azonosító:** AppID `{2B9FD896-752A-4428-B9B5-56C9D275D86F}`, `LaunchPermission` beállítva.
- Naplóüzenetei "THXService:" előtagot használnak.

Egy beállítás átadása: a szolgáltatás beírja az értéket a regisztrybe, majd `PulseEvent`-tel jelez;
az APO az esemény hatására újraolvassa a beállítást.

## Az APO

COM DLL négy exporttal (`DllGetClassObject`, `DllCanUnloadNow`, `DllRegisterServer`,
`DllUnregisterServer`), két ATL osztállyal: `CDysHPAPOSFX` ("THX SFX APO", CLSID
`{D7D659E7-E415-41D7-848C-2A69C2B1EE0E}`) és `CDysHPAPOMFX` ("THX MFX APO", CLSID
`{C57DD664-CB0F-4D5E-B5D8-851AFB2CA685}`). Az MFX osztály az `IMMNotificationClient`-et is
megvalósítja (eszközváltás-értesítés). A Windows hangmotor ezeket tölti be hangeffektként.

Rétegei:

1. **Razer/THX burkoló** (a 66 "saját" függvény): COM-regisztráció, az eseményekre figyelés, a
   beállítások betöltése.
2. **Beállítás-séma (protobuf):** `dysonics::protobufs::apo::razer::pid22AD::headphones::…` és
   `…::microphone::…` üzenetek: `Settings`, `GlobalSettings`, `ChannelSettings`, `UpmixSettings`,
   `EqualizerBand`, `Environment`, `PreProcessor`, `PostProcessor`, `Wall`, `StreamInfo`,
   `CommSettings`, `Preset`. A `22AD` a Razer termékazonosító (PID).
3. **Hangmotor (Dysonics):** egy hanggráf: `DSAudioGraph`, `DSAudioNode`, bemeneti/kimeneti csomópontok,
   `DSEQNode`, `RazerEQNode`, `DSDynamicsNode`, `DSHOADecoderNode`, `DSVirtualHOADecoderNode`
   (magasabb rendű ambisonics), `DSMTBRendererV1Node`, `DSBinauralObjectRenderPipeline`,
   `DysonicsHeadphoneRenderer` / `SpeakerRenderer` / `CommRenderer`, `DSFFT_IPP` (Intel IPP FFT),
   HRTF-betöltés ("Loading HRTFs: input channels = %d, speakers = %d, length = %d"). A szakaszok
   (`IPPCODE`, `RT_CODE`) és a ~3 300 protobuf/Google-függvény mutatja, hogy ez külön, nagy
   harmadik féltől származó motor.

## Kinek a szellemi tulajdona

- A hangmotor **Dysonics** terméke ("Dysonics, Inc.", a szolgáltatás szerzői jogi sora is
  "(c) Dysonics"), a név- és márkahasználat **THX** ("Copyright (c) THX", "THX Spatial").
- A driverek SYSVAD-alapúak (nyilvános minta), a Razer csak a nevet, a hangeszköz-listát és az
  aláírást adta.

## Mit lehet ebből tisztességesen felhasználni

| Cél | Állapot |
|---|---|
| Megérteni, hogyan kapcsolódnak a részek | Kész (ez a dokumentum). |
| Saját virtuális hangeszköz | A Microsoft SYSVAD mintájából építhető, visszafejtés nélkül. |
| Kompatibilis vezérlő a beállításokhoz | Az átviteli út ismert (regisztry + események). A pontos bináris formátum az `Apps`/`Devices` alatt és az események hatása még feltérképezetlen, és csak a gép saját beállításaira való. |
| A hangmotor lemásolása | **Nem készítettem el.** Lásd lent. |

## Amit nem csináltam, és miért

A kért "mindent kinyerni és megépíteni" a Dysonics/THX térhatású hangmotor függvényről függvényre
történő újraalkotását jelentené. Az a licencelt, védett harmadik fél kódjának másolása, nem
együttműködési célú elemzés. Ezért:

- a motor függvényeit nem dokumentáltam egyenként, és nem írtam újra;
- az algoritmusparaméterekből (szűrők, HRTF-adatok) nem vettem ki semmit;
- a `work_*` sort nem töltöttem ki leírásokkal, mert az hamis dokumentáció lenne.

A reforge saját felelős felhasználási szabálya is ezt mondja: az újraírás megfigyelt viselkedésből
készülő **új** kód, nem védett kód reprodukálása.

Ami legitim és megépíthető: egy **saját, eredeti** binaurális hangmotor nyílt HRTF-adatokkal
(például MIT KEMAR vagy SADIE), saját virtuális eszközzel a SYSVAD alapján.

## Hogyan ismételhető meg

```text
folder_inventory   folder=<mappa>
work_plan          target=<mappa> project=<projekt>
binary_classes     path=RZSurroundApo.dll pattern=Dys|Razer|THX
binary_strings     path=RZSurroundService.exe referenced_only=true pattern=RAZER|Global
```
