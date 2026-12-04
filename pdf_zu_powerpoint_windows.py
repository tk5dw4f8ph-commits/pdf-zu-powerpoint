import io
import json
import math
import multiprocessing as mp
import os
import queue
import stat
import sys
import tempfile
import threading
import time
from pathlib import Path

import tkinter as tk
from tkinter import filedialog, messagebox, ttk


# ------------------------------------------------------------
# Anpassbare Grenzen
# ------------------------------------------------------------

TARGET_WIDTH = 1920
TARGET_HEIGHT = 1080

MAX_PDF_BYTES = 100 * 1024 * 1024
MAX_PAGES = 300
MAX_RUNTIME_SECONDS = 10 * 60

# Windows: Grenze für committed memory des Workers.
# Linux: Grenze für den virtuellen Adressraum des Workers.
# Diese beiden Betriebssystemmechanismen sind nicht identisch.
MAX_WORKER_MEMORY_BYTES = 2 * 1024 * 1024 * 1024

MAX_PDF_OBJECTS = 200_000
MAX_INSPECTED_NODES = 500_000
MAX_NESTING_DEPTH = 80

MAX_RENDER_PIXELS = (TARGET_WIDTH + 4) * (TARGET_HEIGHT + 4)

# Summe der komprimierten Bilder, die der PPTX hinzugefügt werden.
# Kein Ersatz für das Prozessspeicherlimit.
MAX_TOTAL_IMAGE_BYTES = 256 * 1024 * 1024

JPEG_QUALITY = 90
COPY_CHUNK_BYTES = 1024 * 1024

MAX_MESSAGE_BYTES = 16 * 1024
MAX_PENDING_MESSAGES = 64
MAX_EVENTS_PER_TICK = 64

WORKER_START_TIMEOUT_SECONDS = 30
RECEIVER_EXIT_GRACE_SECONDS = 2
KILL_DELAY_SECONDS = 2


CONSENT_TEXT = (
    "Bitte prüfe die ausgewählte PDF vor der Verwendung dieser App "
    "mit einem aktuellen Virenscanner.\n\n"
    "Diese App führt KEINEN Virenscan durch. Ihre Struktur- und "
    "Inhaltsprüfungen erkennen nicht alle Bedrohungen.\n\n"
    "Der Arbeitsprozess besitzt Ressourcenlimits, ist aber KEINE "
    "Sicherheitssandbox. Seine Datei- und Netzwerkrechte werden "
    "nicht eingeschränkt.\n\n"
    "Die Umwandlung erfolgt auf eigenes Risiko.\n\n"
    "Mit „Ja“ bestätigst du:\n"
    "• Ich habe die ausgewählte PDF zuvor extern geprüft.\n"
    "• Ich habe die Hinweise verstanden und möchte fortfahren.\n\n"
    "Konvertierung starten?"
)


class SafetyCheckError(Exception):
    """Eine verpflichtende Prüfung wurde nicht bestanden."""


class ProtocolError(Exception):
    """Eine Worker-Nachricht entspricht nicht dem Protokoll."""


# ------------------------------------------------------------
# Ressourcenbegrenzung
# ------------------------------------------------------------

class WindowsJob:
    """
    Windows Job Object mit Speicherlimit.

    Kein Sicherheits-Token, keine Datei- oder Netzwerkisolation.
    Das Handle bleibt im Elternprozess. Beim Schließen werden
    noch zugeordnete Prozesse beendet.
    """

    def __init__(self, memory_limit):
        import ctypes
        from ctypes import wintypes

        self.ctypes = ctypes
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.handle = None

        SIZE_T = ctypes.c_size_t
        ULONG_PTR = ctypes.c_size_t

        class IO_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_ulonglong),
                ("WriteOperationCount", ctypes.c_ulonglong),
                ("OtherOperationCount", ctypes.c_ulonglong),
                ("ReadTransferCount", ctypes.c_ulonglong),
                ("WriteTransferCount", ctypes.c_ulonglong),
                ("OtherTransferCount", ctypes.c_ulonglong),
            ]

        class BASIC_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", SIZE_T),
                ("MaximumWorkingSetSize", SIZE_T),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ULONG_PTR),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", BASIC_LIMIT_INFORMATION),
                ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", SIZE_T),
                ("JobMemoryLimit", SIZE_T),
                ("PeakProcessMemoryUsed", SIZE_T),
                ("PeakJobMemoryUsed", SIZE_T),
            ]

        kernel32 = self.kernel32

        kernel32.CreateJobObjectW.argtypes = [
            ctypes.c_void_p,
            wintypes.LPCWSTR,
        ]
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE

        kernel32.SetInformationJobObject.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        kernel32.SetInformationJobObject.restype = wintypes.BOOL

        kernel32.OpenProcess.argtypes = [
            wintypes.DWORD,
            wintypes.BOOL,
            wintypes.DWORD,
        ]
        kernel32.OpenProcess.restype = wintypes.HANDLE

        kernel32.AssignProcessToJobObject.argtypes = [
            wintypes.HANDLE,
            wintypes.HANDLE,
        ]
        kernel32.AssignProcessToJobObject.restype = wintypes.BOOL

        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        handle = kernel32.CreateJobObjectW(None, None)
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())

        self.handle = handle

        try:
            info = EXTENDED_LIMIT_INFORMATION()

            JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
            JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
            JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000

            info.BasicLimitInformation.LimitFlags = (
                JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                | JOB_OBJECT_LIMIT_PROCESS_MEMORY
                | JOB_OBJECT_LIMIT_JOB_MEMORY
                | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            )

            # Der Konverter benötigt keine weiteren Kindprozesse.
            # Threads sind davon nicht betroffen.
            info.BasicLimitInformation.ActiveProcessLimit = 1
            info.ProcessMemoryLimit = memory_limit
            info.JobMemoryLimit = memory_limit

            JobObjectExtendedLimitInformation = 9

            if not kernel32.SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                ctypes.byref(info),
                ctypes.sizeof(info),
            ):
                raise ctypes.WinError(ctypes.get_last_error())

        except Exception:
            self.close()
            raise

    def assign(self, process_id):
        ctypes = self.ctypes
        kernel32 = self.kernel32

        PROCESS_TERMINATE = 0x0001
        PROCESS_SET_QUOTA = 0x0100

        process_handle = kernel32.OpenProcess(
            PROCESS_TERMINATE | PROCESS_SET_QUOTA,
            False,
            process_id,
        )

        if not process_handle:
            raise ctypes.WinError(ctypes.get_last_error())

        try:
            if not kernel32.AssignProcessToJobObject(
                self.handle,
                process_handle,
            ):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            kernel32.CloseHandle(process_handle)

    def close(self):
        if self.handle is not None:
            self.kernel32.CloseHandle(self.handle)
            self.handle = None


def apply_linux_memory_limit():
    """Wird im Worker vor dem Laden der PDF-Bibliotheken aufgerufen."""
    import resource

    _, current_hard = resource.getrlimit(resource.RLIMIT_AS)

    limit = MAX_WORKER_MEMORY_BYTES
    if current_hard != resource.RLIM_INFINITY:
        limit = min(limit, current_hard)

    if limit <= 0:
        raise SafetyCheckError(
            "Es konnte kein verwendbares Speicherlimit eingerichtet werden."
        )

    resource.setrlimit(resource.RLIMIT_AS, (limit, limit))

    # Keine Core-Dumps mit möglichen PDF-Inhalten erzeugen.
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


# ------------------------------------------------------------
# Dateiprüfung und Arbeitskopie
# ------------------------------------------------------------

def validate_input_path(filename):
    """Prüft Pfad und Größe, ohne einen PDF-Parser aufzurufen."""
    path = Path(filename).expanduser().resolve(strict=True)

    if path.suffix.lower() != ".pdf":
        raise ValueError("Bitte eine Datei mit der Endung .pdf auswählen.")

    info = path.stat()

    if not stat.S_ISREG(info.st_mode):
        raise ValueError("Die Eingabe ist keine reguläre Datei.")

    if info.st_size == 0:
        raise ValueError("Die PDF-Datei ist leer.")

    if info.st_size > MAX_PDF_BYTES:
        raise ValueError(
            "Die PDF überschreitet die erlaubte Größe von "
            f"{MAX_PDF_BYTES // (1024 * 1024)} MiB."
        )

    return path


def create_working_copy(source_filename, destination_filename):
    """
    Erstellt eine größenbegrenzte Arbeitskopie.

    Der tatsächlich geöffnete Dateideskriptor wird nochmals geprüft.
    Dies schützt nicht gegen Manipulationen durch Prozesse mit
    denselben Rechten während des Kopierens.
    """
    source = validate_input_path(source_filename)

    flags = os.O_RDONLY
    flags |= getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)

    descriptor = os.open(source, flags)

    try:
        incoming = os.fdopen(descriptor, "rb")
    except Exception:
        os.close(descriptor)
        raise

    copied = 0

    with incoming:
        info = os.fstat(incoming.fileno())

        if not stat.S_ISREG(info.st_mode):
            raise SafetyCheckError(
                "Die geöffnete Eingabe ist keine reguläre Datei."
            )

        if not 0 < info.st_size <= MAX_PDF_BYTES:
            raise SafetyCheckError(
                "Die Dateigröße hat sich geändert oder ist unzulässig."
            )

        with open(destination_filename, "xb") as outgoing:
            while True:
                chunk = incoming.read(COPY_CHUNK_BYTES)
                if not chunk:
                    break

                copied += len(chunk)

                if copied > MAX_PDF_BYTES:
                    raise SafetyCheckError(
                        "Die PDF überschreitet beim Kopieren "
                        "die erlaubte Dateigröße."
                    )

                outgoing.write(chunk)

    if copied == 0:
        raise SafetyCheckError("Die Arbeitskopie ist leer.")

    # Bewusst strenge Formatvorgabe dieser Anwendung.
    with open(destination_filename, "rb") as incoming:
        if incoming.read(5) != b"%PDF-":
            raise SafetyCheckError(
                "Die Datei beginnt nicht mit dem erwarteten PDF-Kopf."
            )


# ------------------------------------------------------------
# Strenge PDF-Merkmalsprüfung
# ------------------------------------------------------------

def inspect_pdf(filename):
    """
    Kein Virenscan und keine Sicherheitsgarantie.

    Indirekte Objekte werden einzeln untersucht. Innerhalb eines
    Objekts wird nur direkter Verschachtelung gefolgt.
    """
    import pikepdf

    blocked_keys = {
        "/JavaScript",
        "/JS",
        "/OpenAction",
        "/AA",
        "/EmbeddedFiles",
        "/EF",
        "/AF",
        "/XFA",
        "/RichMediaContent",
        "/RichMediaSettings",
    }

    blocked_actions = {
        "/JavaScript",
        "/Launch",
        "/URI",
        "/GoToR",
        "/GoToE",
        "/SubmitForm",
        "/ImportData",
        "/Rendition",
        "/Movie",
        "/Sound",
        "/Thread",
        "/SetOCGState",
        "/Hide",
        "/ResetForm",
        "/Trans",
        "/GoTo3DView",
    }

    blocked_subtypes = {
        "/FileAttachment",
        "/RichMedia",
        "/Movie",
        "/Sound",
        "/Screen",
        "/3D",
    }

    blocked_types = {
        "/EmbeddedFile",
        "/Filespec",
    }

    try:
        with pikepdf.Pdf.open(
            filename,
            attempt_recovery=False,
            suppress_warnings=True,
        ) as document:
            if document.is_encrypted:
                raise SafetyCheckError(
                    "Verschlüsselte PDFs werden nicht verarbeitet."
                )

            if len(document.objects) > MAX_PDF_OBJECTS:
                raise SafetyCheckError(
                    "Die PDF enthält zu viele interne Objekte."
                )

            page_count = len(document.pages)

            if not 1 <= page_count <= MAX_PAGES:
                raise SafetyCheckError(
                    f"Die PDF enthält {page_count} Seiten. "
                    f"Erlaubt sind 1 bis {MAX_PAGES}."
                )

            findings = set()
            visited_nodes = 0
            container_types = (
                pikepdf.Dictionary,
                pikepdf.Stream,
                pikepdf.Array,
            )

            def inspect_shallow(obj):
                """
                Prüft das Objekt selbst und liefert einen Iterator
                über seine unmittelbaren Werte.
                """
                if isinstance(obj, (pikepdf.Dictionary, pikepdf.Stream)):
                    for key, value in obj.items():
                        key_name = str(key)

                        if key_name in blocked_keys:
                            findings.add(
                                f"Nicht zugelassener Eintrag: {key_name}"
                            )

                        if isinstance(value, pikepdf.Name):
                            value_name = str(value)

                            # Bewusst konservative Namensprüfung:
                            # /S kann auch in anderen Kontexten vorkommen.
                            if (
                                key_name == "/S"
                                and value_name in blocked_actions
                            ):
                                findings.add(
                                    "Nicht zugelassener Aktionsname: "
                                    f"{value_name}"
                                )

                            if (
                                key_name == "/Subtype"
                                and value_name in blocked_subtypes
                            ):
                                findings.add(
                                    f"Interaktiver Inhalt: {value_name}"
                                )

                            if (
                                key_name == "/Type"
                                and value_name in blocked_types
                            ):
                                findings.add(
                                    f"Eingebetteter Dateibezug: {value_name}"
                                )

                        yield value

                elif isinstance(obj, pikepdf.Array):
                    yield from obj

            def inspect_direct_tree(root):
                nonlocal visited_nodes

                visited_nodes += 1
                if visited_nodes > MAX_INSPECTED_NODES:
                    raise SafetyCheckError(
                        "Die PDF überschreitet den erlaubten Prüfaufwand."
                    )

                if not isinstance(root, container_types):
                    return

                # Iterator-Stack statt Python-Rekursion.
                # Kein vollständiges großes Array auf den Stack kopieren.
                stack = [(iter(inspect_shallow(root)), 0)]

                while stack:
                    iterator, depth = stack[-1]

                    try:
                        value = next(iterator)
                    except StopIteration:
                        stack.pop()
                        continue

                    visited_nodes += 1

                    if visited_nodes > MAX_INSPECTED_NODES:
                        raise SafetyCheckError(
                            "Die PDF überschreitet den erlaubten Prüfaufwand."
                        )

                    if not isinstance(value, container_types):
                        continue

                    # Diese Objekte werden separat über
                    # document.objects geprüft.
                    if value.is_indirect:
                        continue

                    child_depth = depth + 1

                    if child_depth > MAX_NESTING_DEPTH:
                        raise SafetyCheckError(
                            "Direkte PDF-Objekte sind zu tief verschachtelt."
                        )

                    stack.append(
                        (iter(inspect_shallow(value)), child_depth)
                    )

            # Der Katalog ist normalerweise indirekt und dann bereits
            # in document.objects enthalten.
            if not document.Root.is_indirect:
                inspect_direct_tree(document.Root)

            for obj in document.objects:
                inspect_direct_tree(obj)

            if findings:
                details = "\n".join(
                    f"• {item}" for item in sorted(findings)[:12]
                )

                raise SafetyCheckError(
                    "Die PDF enthält im strengen Modus nicht "
                    "zugelassene Merkmale:\n\n"
                    f"{details}\n\n"
                    "Das ist kein Beweis für Schadsoftware. "
                    "Auch legitime PDFs können abgelehnt werden."
                )

            syntax_issues = document.check_pdf_syntax()
            parser_warnings = document.get_warnings()

            issues = list(syntax_issues) + list(parser_warnings)

            if issues:
                details = "\n".join(
                    f"• {str(issue)[:350]}" for issue in issues[:6]
                )

                raise SafetyCheckError(
                    "Die Strukturprüfung hat Fehler oder Warnungen "
                    "gemeldet. Die Datei wird abgelehnt:\n\n"
                    f"{details}"
                )

            return page_count

    except SafetyCheckError:
        raise
    except pikepdf.PasswordError as error:
        raise SafetyCheckError(
            "Die PDF ist passwortgeschützt."
        ) from error
    except pikepdf.PdfError as error:
        raise SafetyCheckError(
            "Die PDF konnte nicht ohne Strukturfehler geöffnet werden."
        ) from error


# ------------------------------------------------------------
# JSON-Protokoll
# ------------------------------------------------------------

def send_event(connection, kind, **fields):
    event = {"type": kind, **fields}

    payload = json.dumps(
        event,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")

    if len(payload) > MAX_MESSAGE_BYTES:
        raise ProtocolError("Die Worker-Nachricht ist zu groß.")

    connection.send_bytes(payload)


def validate_event(event):
    if type(event) is not dict:
        raise ProtocolError("Eine Nachricht ist kein JSON-Objekt.")

    kind = event.get("type")

    if type(kind) is not str:
        raise ProtocolError("Der Nachrichtentyp fehlt oder ist ungültig.")

    if kind == "status":
        if set(event) != {"type", "text"}:
            raise ProtocolError("Ungültige Statusnachricht.")

        text = event["text"]
        if type(text) is not str or not 1 <= len(text) <= 400:
            raise ProtocolError("Ungültiger Statustext.")

    elif kind == "progress":
        if set(event) != {"type", "current", "total"}:
            raise ProtocolError("Ungültige Fortschrittsnachricht.")

        current = event["current"]
        total = event["total"]

        # bool ist eine int-Unterklasse und wird hier ausgeschlossen.
        if type(current) is not int or type(total) is not int:
            raise ProtocolError("Ungültige Fortschrittswerte.")

        if not 1 <= total <= MAX_PAGES or not 0 <= current <= total:
            raise ProtocolError("Fortschrittswerte außerhalb der Grenzen.")

    elif kind == "ready":
        if set(event) != {"type"}:
            raise ProtocolError("Ungültige Abschlussnachricht.")

    elif kind == "error":
        if set(event) != {"type", "text"}:
            raise ProtocolError("Ungültige Fehlermeldung.")

        text = event["text"]
        if type(text) is not str or not 1 <= len(text) <= 2500:
            raise ProtocolError("Ungültiger Fehlertext.")

    else:
        raise ProtocolError("Unbekannter Nachrichtentyp.")

    return event


def receiver_thread(connection, inbox, stop_event, done_event):
    """
    Nur dieser Thread liest aus der Pipe.

    recv_bytes kann bei unvollständigen Nachrichten blockieren.
    Deshalb läuft es nicht im Tk-Hauptthread.
    """

    def enqueue(item):
        while not stop_event.is_set():
            try:
                inbox.put(item, timeout=0.1)
                return True
            except queue.Full:
                continue
        return False

    try:
        while not stop_event.is_set():
            try:
                payload = connection.recv_bytes(
                    maxlength=MAX_MESSAGE_BYTES
                )
            except EOFError:
                break

            event = json.loads(payload.decode("utf-8"))
            validate_event(event)

            if not enqueue(("event", event)):
                break

    except Exception as error:
        if not stop_event.is_set():
            detail = str(error).strip()[:400] or type(error).__name__
            enqueue(("transport_error", detail))

    finally:
        try:
            connection.close()
        except OSError:
            pass

        done_event.set()


# ------------------------------------------------------------
# Konvertierungsprozess
# ------------------------------------------------------------

def convert_worker(
    source_filename,
    working_filename,
    output_filename,
    use_jpeg,
    start_gate,
    connection,
):
    """
    Ressourcenbegrenzter Worker.

    KEINE Sicherheitssandbox: keine Rechte-, Datei- oder
    Netzwerkisolation.
    """
    try:
        # Unter Windows setzt der Elternprozess zuerst das Job-Limit.
        # Erst danach wird die Freigabe erteilt.
        if not start_gate.wait(WORKER_START_TIMEOUT_SECONDS):
            raise SafetyCheckError(
                "Die Startfreigabe wurde nicht rechtzeitig erteilt."
            )

        if sys.platform.startswith("linux"):
            apply_linux_memory_limit()
        elif os.name != "nt":
            raise SafetyCheckError(
                "Diese Version unterstützt Speicherlimits nur "
                "unter Windows und Linux."
            )

        send_event(
            connection,
            "status",
            text="PDF-Arbeitskopie wird im temporären Ordner erstellt …",
        )
        create_working_copy(source_filename, working_filename)

        send_event(
            connection,
            "status",
            text="PDF-Struktur und nicht zugelassene Merkmale werden geprüft …",
        )
        checked_page_count = inspect_pdf(working_filename)

        import pymupdf
        from PIL import Image
        from pptx import Presentation
        from pptx.util import Inches

        send_event(
            connection,
            "status",
            text="Vorprüfungen bestanden. Die Seiten werden gerendert …",
        )

        presentation = Presentation()
        presentation.slide_width = Inches(20)
        presentation.slide_height = Inches(11.25)

        properties = presentation.core_properties
        properties.author = ""
        properties.last_modified_by = ""
        properties.title = ""
        properties.subject = ""
        properties.keywords = ""
        properties.comments = ""

        blank_layout = presentation.slide_layouts[6]
        total_image_bytes = 0

        with pymupdf.open(working_filename) as document:
            if not document.is_pdf:
                raise SafetyCheckError(
                    "Der Renderer erkennt die Arbeitskopie nicht als PDF."
                )

            if document.needs_pass or document.is_encrypted:
                raise SafetyCheckError(
                    "Der Renderer meldet eine verschlüsselte PDF."
                )

            if document.is_repaired:
                raise SafetyCheckError(
                    "Der Renderer musste die PDF reparieren. "
                    "Die Konvertierung wird gestoppt."
                )

            total = len(document)

            if total != checked_page_count:
                raise SafetyCheckError(
                    "Die PDF-Prüfer melden unterschiedliche Seitenzahlen."
                )

            if not 1 <= total <= MAX_PAGES:
                raise SafetyCheckError("Ungültige Seitenzahl.")

            send_event(
                connection,
                "progress",
                current=0,
                total=total,
            )

            for index in range(total):
                page = document.load_page(index)
                rect = page.rect

                dimensions = (
                    rect.x0,
                    rect.y0,
                    rect.x1,
                    rect.y1,
                    rect.width,
                    rect.height,
                )

                if (
                    not all(math.isfinite(value) for value in dimensions)
                    or rect.width <= 0
                    or rect.height <= 0
                ):
                    raise SafetyCheckError(
                        f"Seite {index + 1} hat ungültige Abmessungen."
                    )

                scale = min(
                    TARGET_WIDTH / rect.width,
                    TARGET_HEIGHT / rect.height,
                )

                if not math.isfinite(scale) or scale <= 0:
                    raise SafetyCheckError(
                        f"Seite {index + 1} kann nicht skaliert werden."
                    )

                pixmap = page.get_pixmap(
                    matrix=pymupdf.Matrix(scale, scale),
                    colorspace=pymupdf.csRGB,
                    alpha=False,
                    annots=True,
                )

                if (
                    pixmap.width <= 0
                    or pixmap.height <= 0
                    or pixmap.width > TARGET_WIDTH + 4
                    or pixmap.height > TARGET_HEIGHT + 4
                    or pixmap.width * pixmap.height > MAX_RENDER_PIXELS
                ):
                    raise SafetyCheckError(
                        f"Seite {index + 1} erzeugt "
                        "unerwartete Bildabmessungen."
                    )

                with Image.frombytes(
                    "RGB",
                    (pixmap.width, pixmap.height),
                    pixmap.samples,
                ) as image:
                    image.thumbnail(
                        (TARGET_WIDTH, TARGET_HEIGHT),
                        Image.Resampling.LANCZOS,
                    )

                    with Image.new(
                        "RGB",
                        (TARGET_WIDTH, TARGET_HEIGHT),
                        "white",
                    ) as canvas:
                        left = (TARGET_WIDTH - image.width) // 2
                        top = (TARGET_HEIGHT - image.height) // 2
                        canvas.paste(image, (left, top))

                        with io.BytesIO() as buffer:
                            if use_jpeg:
                                canvas.save(
                                    buffer,
                                    format="JPEG",
                                    quality=JPEG_QUALITY,
                                    subsampling=0,
                                )
                            else:
                                canvas.save(buffer, format="PNG")

                            image_bytes = buffer.tell()
                            total_image_bytes += image_bytes

                            if total_image_bytes > MAX_TOTAL_IMAGE_BYTES:
                                raise SafetyCheckError(
                                    "Das Gesamtbudget für Folienbilder "
                                    "wurde überschritten.\n\n"
                                    "Bitte verwende eine kürzere PDF "
                                    "oder aktiviere die JPEG-Option."
                                )

                            buffer.seek(0)

                            slide = presentation.slides.add_slide(
                                blank_layout
                            )
                            slide.shapes.add_picture(
                                buffer,
                                left=0,
                                top=0,
                                width=presentation.slide_width,
                                height=presentation.slide_height,
                            )

                del pixmap
                del page

                send_event(
                    connection,
                    "progress",
                    current=index + 1,
                    total=total,
                )

        send_event(
            connection,
            "status",
            text="Präsentation wird temporär gespeichert …",
        )

        with open(output_filename, "xb") as output:
            presentation.save(output)
            output.flush()
            os.fsync(output.fileno())

        send_event(connection, "ready")

    except MemoryError:
        try:
            send_event(
                connection,
                "error",
                text=(
                    "Der Worker konnte keinen weiteren Speicher "
                    "reservieren. Bitte verwende eine kleinere PDF "
                    "oder aktiviere die JPEG-Option."
                ),
            )
        except Exception:
            pass

    except Exception as error:
        detail = str(error).strip()[:2500] or type(error).__name__

        try:
            send_event(connection, "error", text=detail)
        except Exception:
            pass

    finally:
        connection.close()


# ------------------------------------------------------------
# GUI
# ------------------------------------------------------------

class Application:
    def __init__(self, root):
        self.root = root
        self.context = mp.get_context("spawn")

        self.process = None
        self.job = None
        self.connection = None
        self.start_gate = None

        self.input_workspace = None
        self.output_workspace = None
        self.temporary_output = None
        self.output_path = None
        self.source_path = None

        self.reader = None
        self.reader_stop = None
        self.reader_done = None
        self.inbox = None

        self.started_at = None
        self.stop_started_at = None
        self.dead_since = None
        self.stop_reason = None
        self.worker_result = None

        self.progress_total = None
        self.progress_current = 0

        self.busy = False
        self.finishing = False
        self.close_after_stop = False
        self.closed = False

        root.title("PDF zu PowerPoint – mit Ressourcenlimits")
        root.geometry("720x530")
        root.minsize(480, 490)

        frame = ttk.Frame(root, padding=24)
        frame.pack(fill="both", expand=True)

        ttk.Label(
            frame,
            text="PDF → PowerPoint",
            font=("", 18, "bold"),
        ).pack(anchor="w")

        ttk.Label(
            frame,
            text=(
                "Eine PDF-Seite pro Folie · Full HD\n"
                "Ohne Verzerrung · Weiße Ränder bei Bedarf"
            ),
        ).pack(anchor="w", pady=(10, 12))

        ttk.Label(
            frame,
            text=(
                f"Grenzen: {MAX_PDF_BYTES // (1024 * 1024)} MiB PDF · "
                f"{MAX_PAGES} Seiten · "
                f"{MAX_RUNTIME_SECONDS // 60} Minuten\n"
                f"Worker-Speicherlimit: "
                f"{MAX_WORKER_MEMORY_BYTES // (1024 * 1024)} MiB\n"
                f"Bilddatenbudget: "
                f"{MAX_TOTAL_IMAGE_BYTES // (1024 * 1024)} MiB\n\n"
                "Kein Virenscan und keine Sicherheitssandbox. "
                "Auch legitime PDFs können im strengen Modus "
                "abgelehnt werden."
            ),
            wraplength=620,
        ).pack(anchor="w", pady=(0, 14))

        self.jpeg_enabled = tk.BooleanVar(value=False)

        self.jpeg_checkbox = ttk.Checkbutton(
            frame,
            text=(
                "JPEG verwenden – kleinere Dateien bei Scans/Fotos, "
                "aber verlustbehaftet"
            ),
            variable=self.jpeg_enabled,
        )
        self.jpeg_checkbox.pack(anchor="w", pady=(0, 16))

        buttons = ttk.Frame(frame)
        buttons.pack(anchor="w")

        self.start_button = ttk.Button(
            buttons,
            text="PDF auswählen",
            command=self.start,
        )
        self.start_button.pack(side="left")

        self.cancel_button = ttk.Button(
            buttons,
            text="Abbrechen",
            command=self.cancel,
            state="disabled",
        )
        self.cancel_button.pack(side="left", padx=(10, 0))

        self.progress = ttk.Progressbar(frame, mode="determinate")
        self.progress.pack(fill="x", pady=(20, 8))

        self.status = tk.StringVar(value="Bereit.")

        ttk.Label(
            frame,
            textvariable=self.status,
            wraplength=620,
        ).pack(anchor="w")

        root.protocol("WM_DELETE_WINDOW", self.close)
        root.after(100, self.check_worker)

    def start(self):
        if self.busy:
            return

        if os.name != "nt" and not sys.platform.startswith("linux"):
            messagebox.showerror(
                "Betriebssystem nicht unterstützt",
                (
                    "Diese Version unterstützt verpflichtende "
                    "Speicherlimits nur unter Windows und Linux."
                ),
                parent=self.root,
            )
            return

        selected_pdf = filedialog.askopenfilename(
            parent=self.root,
            title="PDF auswählen",
            filetypes=[
                ("PDF-Dateien", ("*.pdf", "*.PDF")),
            ],
        )

        if not selected_pdf:
            return

        try:
            pdf_path = validate_input_path(selected_pdf)
        except Exception as error:
            messagebox.showerror(
                "Ungültige Eingabe",
                str(error),
                parent=self.root,
            )
            return

        if not messagebox.askyesno(
            "Hinweise bestätigen",
            CONSENT_TEXT,
            icon="warning",
            default=messagebox.NO,
            parent=self.root,
        ):
            self.status.set("Nicht gestartet: Bestätigung fehlt.")
            return

        selected_output = filedialog.asksaveasfilename(
            parent=self.root,
            title="PowerPoint speichern",
            initialdir=str(pdf_path.parent),
            initialfile=f"{pdf_path.stem}.pptx",
            defaultextension=".pptx",
            filetypes=[("PowerPoint-Präsentation", "*.pptx")],
            # Eine Bestätigung erfolgt unmittelbar vor dem Ersetzen.
            confirmoverwrite=False,
        )

        if not selected_output:
            return

        sender = None

        try:
            selected_path = Path(selected_output).expanduser()
            output_parent = selected_path.parent.resolve(strict=True)
            output_path = output_parent / selected_path.name

            if output_path.suffix.lower() != ".pptx":
                raise ValueError(
                    "Die Ausgabedatei muss die Endung .pptx haben."
                )

            self.validate_output_path(output_path, pdf_path)

            self.source_path = pdf_path
            self.output_path = output_path

            # Enthält nur die PDF-Arbeitskopie.
            # Kein automatisches Ablegen der Eingabe im Ausgabeordner.
            self.input_workspace = tempfile.TemporaryDirectory(
                prefix="pdf-to-pptx-input-",
            )

            # Nur das temporäre Ergebnis liegt auf dem Zieldateisystem.
            self.output_workspace = tempfile.TemporaryDirectory(
                prefix=".pdf-to-pptx-output-",
                dir=str(output_parent),
            )

            working_path = (
                Path(self.input_workspace.name) / "input.pdf"
            )
            self.temporary_output = (
                Path(self.output_workspace.name) / "presentation.pptx"
            )

            self.inbox = queue.Queue(
                maxsize=MAX_PENDING_MESSAGES
            )
            self.reader_stop = threading.Event()
            self.reader_done = threading.Event()
            self.start_gate = self.context.Event()

            receiver, sender = self.context.Pipe(duplex=False)
            self.connection = receiver

            if os.name == "nt":
                self.job = WindowsJob(MAX_WORKER_MEMORY_BYTES)

            self.process = self.context.Process(
                target=convert_worker,
                args=(
                    str(pdf_path),
                    str(working_path),
                    str(self.temporary_output),
                    bool(self.jpeg_enabled.get()),
                    self.start_gate,
                    sender,
                ),
                daemon=True,
            )

            self.started_at = time.monotonic()
            self.stop_started_at = None
            self.dead_since = None
            self.stop_reason = None
            self.worker_result = None
            self.progress_total = None
            self.progress_current = 0
            self.close_after_stop = False

            self.process.start()

            sender.close()
            sender = None

            # Noch keine PDF-Verarbeitung: Der Worker wartet am Gate.
            if self.job is not None:
                self.job.assign(self.process.pid)

            self.reader = threading.Thread(
                target=receiver_thread,
                args=(
                    receiver,
                    self.inbox,
                    self.reader_stop,
                    self.reader_done,
                ),
                daemon=True,
                name="pdf-worker-receiver",
            )
            self.reader.start()

            self.busy = True
            self.set_busy_controls(True)
            self.progress["maximum"] = 1
            self.progress["value"] = 0
            self.status.set("Verarbeitung wird gestartet …")

            self.start_gate.set()

        except Exception as error:
            if sender is not None:
                try:
                    sender.close()
                except OSError:
                    pass

            cleanup_error = self.release_resources()
            self.busy = False
            self.set_busy_controls(False)

            detail = str(error).strip() or type(error).__name__

            if cleanup_error:
                detail += f"\n\n{cleanup_error}"

            messagebox.showerror(
                "Start fehlgeschlagen",
                (
                    f"{detail}\n\n"
                    "Wenn das vorgeschriebene Ressourcenlimit nicht "
                    "eingerichtet werden kann, wird nicht konvertiert."
                ),
                parent=self.root,
            )

    @staticmethod
    def validate_output_path(output_path, source_path):
        if output_path.is_symlink():
            raise ValueError(
                "Die Zieldatei darf keine symbolische Verknüpfung sein."
            )

        if output_path.resolve() == source_path:
            raise ValueError(
                "Quell- und Zieldatei müssen verschieden sein."
            )

        if output_path.exists():
            if not output_path.is_file():
                raise ValueError(
                    "Der Zielpfad ist keine reguläre Datei."
                )

            # Die Quelle könnte inzwischen entfernt worden sein.
            if source_path.exists() and os.path.samefile(
                source_path,
                output_path,
            ):
                raise ValueError(
                    "Quell- und Zieldatei müssen verschieden sein."
                )

    def set_busy_controls(self, busy):
        self.start_button.config(
            state="disabled" if busy else "normal"
        )
        self.jpeg_checkbox.config(
            state="disabled" if busy else "normal"
        )
        self.cancel_button.config(
            state="normal" if busy else "disabled"
        )

    def cancel(self):
        if self.busy and not self.finishing:
            self.request_stop("Die Verarbeitung wurde abgebrochen.")

    def request_stop(self, reason):
        if self.stop_reason is not None:
            return

        self.stop_reason = reason
        self.stop_started_at = time.monotonic()
        self.cancel_button.config(state="disabled")
        self.status.set("Arbeitsprozess wird beendet …")

        if self.process is not None and self.process.is_alive():
            try:
                self.process.terminate()
            except (OSError, ValueError):
                pass

    def read_worker_events(self):
        if self.inbox is None:
            return

        for _ in range(MAX_EVENTS_PER_TICK):
            try:
                category, content = self.inbox.get_nowait()
            except queue.Empty:
                break

            if category == "transport_error":
                raise ProtocolError(
                    f"Fehler im Nachrichtenkanal: {content}"
                )

            if category != "event":
                raise ProtocolError("Unbekannter interner Nachrichtentyp.")

            event = validate_event(content)

            if self.worker_result is not None:
                raise ProtocolError(
                    "Nach einem Abschluss wurden weitere Nachrichten gesendet."
                )

            kind = event["type"]

            if kind == "status":
                if self.stop_reason is None:
                    self.status.set(event["text"])

            elif kind == "progress":
                current = event["current"]
                total = event["total"]

                if self.progress_total is None:
                    self.progress_total = total
                elif total != self.progress_total:
                    raise ProtocolError(
                        "Die gemeldete Gesamtseitenzahl hat sich geändert."
                    )

                if current < self.progress_current:
                    raise ProtocolError(
                        "Der gemeldete Fortschritt ist rückwärts gelaufen."
                    )

                self.progress_current = current

                if self.stop_reason is None:
                    self.progress["maximum"] = total
                    self.progress["value"] = current
                    self.status.set(
                        f"Seite {current} von {total} verarbeitet …"
                    )

            elif kind == "ready":
                if (
                    self.progress_total is None
                    or self.progress_current != self.progress_total
                ):
                    raise ProtocolError(
                        "Abschluss ohne vollständigen Seitenfortschritt."
                    )

                self.worker_result = ("ready",)

            elif kind == "error":
                self.worker_result = ("error", event["text"])

    def check_worker(self):
        try:
            if not self.busy or self.process is None:
                return

            try:
                self.read_worker_events()
            except Exception as error:
                self.request_stop(
                    "Die Worker-Kommunikation ist fehlgeschlagen:\n\n"
                    f"{str(error)[:800]}"
                )

            now = time.monotonic()

            if (
                self.stop_reason is None
                and now - self.started_at > MAX_RUNTIME_SECONDS
            ):
                self.request_stop(
                    "Das Zeitlimit wurde überschritten. "
                    "Prüfung und Konvertierung wurden gestoppt."
                )

            if (
                self.stop_reason is not None
                and self.process.is_alive()
                and now - self.stop_started_at > KILL_DELAY_SECONDS
            ):
                try:
                    self.process.kill()
                except (OSError, ValueError):
                    pass

            if self.process.is_alive():
                return

            self.process.join()

            if self.dead_since is None:
                self.dead_since = now

            # Noch eintreffende, bereits gesendete Nachrichten abholen.
            try:
                self.read_worker_events()
            except Exception as error:
                self.request_stop(
                    "Die Worker-Kommunikation ist fehlgeschlagen:\n\n"
                    f"{str(error)[:800]}"
                )

            reader_finished = (
                self.reader_done is not None
                and self.reader_done.is_set()
            )
            inbox_empty = self.inbox is None or self.inbox.empty()

            if reader_finished and inbox_empty:
                self.finish()

            elif now - self.dead_since > RECEIVER_EXIT_GRACE_SECONDS:
                self.request_stop(
                    "Der Nachrichtenkanal wurde nach Prozessende "
                    "nicht ordnungsgemäß geschlossen."
                )
                self.finish()

        except Exception as error:
            # Keine unkontrollierte Callback-Ausnahme mit dauerhaft
            # aktivem GUI-Zustand stehen lassen.
            if self.busy:
                self.request_stop(
                    "Interner Fehler bei der Prozessüberwachung:\n\n"
                    f"{str(error)[:800]}"
                )

        finally:
            if not self.closed:
                self.root.after(100, self.check_worker)

    def finish(self):
        if self.finishing:
            return

        self.finishing = True
        self.cancel_button.config(state="disabled")

        output_path = self.output_path
        success = False
        error = None
        durability_warning = None

        try:
            if self.stop_reason is not None:
                error = self.stop_reason

            elif self.process.exitcode != 0:
                error = (
                    "Der Arbeitsprozess wurde unerwartet beendet.\n\n"
                    "Mögliche Ursachen sind das Speicherlimit, "
                    "eine beschädigte PDF oder ein Bibliotheksfehler."
                )

            elif self.worker_result is None:
                error = (
                    "Der Worker hat kein vollständiges Ergebnis geliefert."
                )

            elif self.worker_result[0] == "error":
                error = self.worker_result[1]

            elif self.worker_result[0] != "ready":
                error = "Unbekanntes Abschlussergebnis."

            else:
                if (
                    self.temporary_output is None
                    or self.temporary_output.is_symlink()
                    or not self.temporary_output.is_file()
                    or self.temporary_output.stat().st_size == 0
                ):
                    raise ValueError(
                        "Es wurde keine vollständige Präsentation erzeugt."
                    )

                self.validate_output_path(
                    output_path,
                    self.source_path,
                )

                if output_path.exists():
                    if not messagebox.askyesno(
                        "Datei ersetzen?",
                        (
                            "Diese Datei existiert bereits:\n\n"
                            f"{output_path}\n\n"
                            "Soll sie durch die fertige Präsentation "
                            "ersetzt werden?"
                        ),
                        default=messagebox.NO,
                        parent=self.root,
                    ):
                        error = (
                            "Speichern abgebrochen. "
                            "Die vorhandene Datei wurde nicht ersetzt."
                        )

                if error is None:
                    # Nach dem modalen Dialog nochmals kontrollieren.
                    self.validate_output_path(
                        output_path,
                        self.source_path,
                    )

                    os.replace(self.temporary_output, output_path)
                    self.temporary_output = None
                    success = True

                    # Zusätzliche Absturzbeständigkeit unter POSIX.
                    # Nicht jedes Dateisystem unterstützt Verzeichnis-fsync.
                    if os.name == "posix":
                        directory_fd = None

                        try:
                            directory_fd = os.open(
                                output_path.parent,
                                os.O_RDONLY
                                | getattr(os, "O_DIRECTORY", 0),
                            )
                            os.fsync(directory_fd)
                        except OSError as exception:
                            durability_warning = (
                                "Die Datei wurde gespeichert. "
                                "Die zusätzliche Synchronisierung des "
                                "Ausgabeverzeichnisses war jedoch "
                                "nicht möglich:\n\n"
                                f"{exception}"
                            )
                        finally:
                            if directory_fd is not None:
                                os.close(directory_fd)

        except Exception as exception:
            error = f"Speichern fehlgeschlagen:\n{exception}"

        cleanup_error = self.release_resources()

        self.busy = False
        self.finishing = False
        self.set_busy_controls(False)

        if self.close_after_stop:
            if cleanup_error:
                messagebox.showwarning(
                    "Temporäre Dateien",
                    cleanup_error,
                    parent=self.root,
                )

            self.closed = True
            self.root.destroy()
            return

        if success:
            self.status.set("Fertig. Die Präsentation wurde gespeichert.")

            messagebox.showinfo(
                "Konvertierung abgeschlossen",
                (
                    f"Gespeichert:\n{output_path}\n\n"
                    "Die implementierten Prüfungen wurden bestanden. "
                    "Das ist keine Garantie für Schadsoftwarefreiheit."
                ),
                parent=self.root,
            )
        else:
            self.status.set("Verarbeitung nicht abgeschlossen.")

            messagebox.showwarning(
                "Verarbeitung gestoppt",
                error or "Unbekannter Fehler.",
                parent=self.root,
            )

        if durability_warning:
            messagebox.showwarning(
                "Synchronisierung",
                durability_warning,
                parent=self.root,
            )

        if cleanup_error:
            messagebox.showwarning(
                "Temporäre Dateien",
                cleanup_error,
                parent=self.root,
            )

    def release_resources(self):
        """
        Nur für Startfehler oder nach Prozessende verwenden.

        Bei Startfehlern kann ein Worker noch am Start-Gate warten.
        Vor dem Löschen seiner Arbeitsdateien wird er beendet.
        """
        warnings = []
        process_stopped = True

        if self.reader_stop is not None:
            self.reader_stop.set()

        # Unter Windows beendet das Schließen des Jobs auch einen
        # eventuell noch laufenden zugeordneten Worker.
        if self.job is not None:
            try:
                self.job.close()
            except Exception as error:
                warnings.append(
                    f"Windows-Job konnte nicht geschlossen werden: {error}"
                )
            self.job = None

        if self.process is not None:
            try:
                if self.process.pid is not None:
                    if self.process.is_alive():
                        self.process.terminate()
                        self.process.join(timeout=1)

                    if self.process.is_alive():
                        self.process.kill()
                        self.process.join(timeout=1)

                    process_stopped = not self.process.is_alive()

                    if process_stopped:
                        self.process.join()

                if process_stopped:
                    self.process.close()

            except (OSError, ValueError) as error:
                warnings.append(
                    f"Prozessressourcen konnten nicht vollständig "
                    f"freigegeben werden: {error}"
                )

            if process_stopped:
                self.process = None

        if self.connection is not None:
            try:
                self.connection.close()
            except OSError:
                pass
            self.connection = None

        if self.reader is not None and self.reader.ident is not None:
            self.reader.join(timeout=0.1)

        self.reader = None
        self.reader_stop = None
        self.reader_done = None
        self.inbox = None
        self.start_gate = None

        if not process_stopped:
            # Nicht weiterarbeiten, während ein Worker noch aktiv ist.
            # os._exit wird bewusst nicht benutzt.
            warnings.append(
                "Der Arbeitsprozess konnte nicht beendet werden. "
                "Die Anwendung muss geschlossen und der Prozess "
                "gegebenenfalls im Task-Manager beendet werden."
            )
            self.start_button.config(state="disabled")

            # Verhindert einen neuen Lauf mit überschriebenem Handle.
            self.closed = True
            self.root.after_idle(self.root.destroy)

        else:
            for attribute in ("input_workspace", "output_workspace"):
                workspace = getattr(self, attribute)

                if workspace is None:
                    continue

                workspace_name = workspace.name

                try:
                    workspace.cleanup()
                except OSError as error:
                    warnings.append(
                        "Temporäre Dateien konnten nicht vollständig "
                        "gelöscht werden:\n"
                        f"{workspace_name}\n{error}"
                    )

                setattr(self, attribute, None)

        self.temporary_output = None
        self.output_path = None
        self.source_path = None

        return "\n\n".join(warnings) if warnings else None

    def close(self):
        if self.finishing:
            return

        if self.busy:
            if self.stop_reason is not None:
                self.close_after_stop = True
                self.status.set(
                    "Arbeitsprozess wird beendet. "
                    "Anschließend schließt sich das Fenster …"
                )
                return

            if messagebox.askyesno(
                "Verarbeitung abbrechen und schließen?",
                (
                    "Soll die Verarbeitung abgebrochen werden?\n"
                    "Das Fenster schließt sich nach dem Aufräumen."
                ),
                default=messagebox.NO,
                parent=self.root,
            ):
                self.close_after_stop = True
                self.request_stop(
                    "Die Verarbeitung wurde beim Schließen abgebrochen."
                )
            return

        self.closed = True
        self.root.destroy()


if __name__ == "__main__":
    # Muss vor dem Erzeugen von Tk und vor dem Start weiterer
    # Prozesse aufgerufen werden, insbesondere bei PyInstaller.
    mp.freeze_support()

    root = tk.Tk()
    Application(root)
    root.mainloop()
