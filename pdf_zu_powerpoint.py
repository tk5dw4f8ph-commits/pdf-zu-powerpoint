import io
import math
import multiprocessing as mp
import os
import tempfile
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

MAX_PDF_OBJECTS = 200_000
MAX_INSPECTED_NODES = 500_000
MAX_NESTING_DEPTH = 80

MAX_RENDER_PIXELS = (TARGET_WIDTH + 4) * (TARGET_HEIGHT + 4)

COPY_CHUNK_BYTES = 1024 * 1024


CONSENT_TEXT = (
    "Bitte prüfe die ausgewählte PDF vor der Verwendung dieser App "
    "mit einem aktuellen Virenscanner auf Viren und Schadsoftware.\n\n"
    "Diese App führt KEINEN Virenscan durch. Ihre zusätzlichen "
    "Struktur- und Inhaltsprüfungen können nicht alle Bedrohungen "
    "erkennen und garantieren keine ungefährliche Datei.\n\n"
    "Die Umwandlung von PDF in PPTX erfolgt auf eigenes Risiko.\n\n"
    "Mit „Ja“ bestätigst du:\n"
    "• Ich habe die ausgewählte PDF zuvor auf Viren und "
    "Schadsoftware geprüft.\n"
    "• Ich habe die Hinweise verstanden und möchte die "
    "Konvertierung auf eigenes Risiko starten.\n\n"
    "Möchtest du fortfahren?"
)


class SafetyCheckError(Exception):
    """Eine verpflichtende Prüfung wurde nicht bestanden."""


def validate_input_path(filename):
    """Prüft Pfad und Dateigröße, ohne einen PDF-Parser aufzurufen."""
    path = Path(filename).expanduser().resolve(strict=True)

    if not path.is_file():
        raise ValueError("Die Eingabe ist keine reguläre Datei.")

    if path.suffix.lower() != ".pdf":
        raise ValueError("Bitte eine Datei mit der Endung .pdf auswählen.")

    size = path.stat().st_size

    if size == 0:
        raise ValueError("Die PDF-Datei ist leer.")

    if size > MAX_PDF_BYTES:
        limit = MAX_PDF_BYTES // (1024 * 1024)
        raise ValueError(
            f"Die PDF überschreitet die erlaubte Größe von {limit} MiB."
        )

    return path


def create_working_copy(source_filename, destination_filename):
    """
    Erstellt eine größenbegrenzte Arbeitskopie.

    Prüfung und Konvertierung verwenden danach ausschließlich diese Kopie.
    Die Kopie ist kein Schutz gegen andere Prozesse mit denselben Rechten.
    """
    source = validate_input_path(source_filename)
    copied = 0

    with open(source, "rb") as incoming:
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

    # Konservative Formatprüfung vor dem eigentlichen PDF-Parser.
    with open(destination_filename, "rb") as incoming:
        if incoming.read(5) != b"%PDF-":
            raise SafetyCheckError(
                "Die Datei beginnt nicht mit einem gültigen PDF-Kopf."
            )


def inspect_pdf(filename):
    """
    Strenge Struktur- und Merkmalsprüfung.

    Kein Virenscan, keine Signaturvalidierung und kein Nachweis,
    dass eine PDF ungefährlich ist.
    """
    import pikepdf

    # Diese Schlüssel weisen auf aktive oder eingebettete Inhalte hin.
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

    # Aktionen, die im strengen Modus nicht zugelassen werden.
    blocked_actions = {
        "/JavaScript",
        "/Launch",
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
                    "Verschlüsselte PDFs werden in dieser Version "
                    "nicht verarbeitet."
                )

            page_count = len(document.pages)

            if not 1 <= page_count <= MAX_PAGES:
                raise SafetyCheckError(
                    f"Die PDF enthält {page_count} Seiten. "
                    f"Erlaubt sind 1 bis {MAX_PAGES} Seiten."
                )

            if len(document.objects) > MAX_PDF_OBJECTS:
                raise SafetyCheckError(
                    "Die PDF enthält zu viele interne Objekte."
                )

            findings = set()
            seen_indirect = set()
            visited_nodes = 0

            def inspect_object(obj, depth=0):
                nonlocal visited_nodes

                if depth > MAX_NESTING_DEPTH:
                    raise SafetyCheckError(
                        "Die PDF ist ungewöhnlich tief verschachtelt."
                    )

                visited_nodes += 1

                if visited_nodes > MAX_INSPECTED_NODES:
                    raise SafetyCheckError(
                        "Die PDF überschreitet den erlaubten Prüfaufwand."
                    )

                if not isinstance(
                    obj,
                    (pikepdf.Dictionary, pikepdf.Stream, pikepdf.Array),
                ):
                    return

                # Verhindert Endlosschleifen durch Objektverweise.
                if obj.is_indirect:
                    identifier = obj.objgen

                    if identifier in seen_indirect:
                        return

                    seen_indirect.add(identifier)

                if isinstance(obj, (pikepdf.Dictionary, pikepdf.Stream)):
                    for key, value in obj.items():
                        key_name = str(key)

                        if key_name in blocked_keys:
                            findings.add(f"Nicht zugelassener Eintrag: {key_name}")

                        if isinstance(value, pikepdf.Name):
                            value_name = str(value)

                            if key_name == "/S":
                                if value_name in blocked_actions:
                                    findings.add(
                                        f"Nicht zugelassene Aktion: {value_name}"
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

                        inspect_object(value, depth + 1)

                elif isinstance(obj, pikepdf.Array):
                    for value in obj:
                        inspect_object(value, depth + 1)

            # Auch nicht direkt vom Dokumentkatalog erreichbare
            # indirekte Objekte werden untersucht.
            inspect_object(document.Root)

            for obj in document.objects:
                inspect_object(obj)

            if findings:
                details = "\n".join(
                    f"• {item}" for item in sorted(findings)[:12]
                )
                raise SafetyCheckError(
                    "Die PDF enthält Merkmale, die im strengen "
                    "Prüfmodus nicht zugelassen sind:\n\n"
                    f"{details}\n\n"
                    "Dies ist kein Beweis für Schadsoftware. "
                    "Auch legitime PDFs können solche Merkmale enthalten."
                )

            # pikepdf verwendet die qpdf-Bibliothek.
            # Eine separate qpdf-Installation ist nicht erforderlich.
            syntax_issues = document.check_pdf_syntax()
            parser_warnings = document.get_warnings()

            issues = list(syntax_issues) + list(parser_warnings)

            if issues:
                details = "\n".join(
                    f"• {str(issue)[:350]}" for issue in issues[:6]
                )
                raise SafetyCheckError(
                    "Die Strukturprüfung hat Fehler oder Warnungen "
                    "gemeldet. Die Datei wird vorsorglich abgelehnt:\n\n"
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


def convert_worker(source_filename, working_filename, output_filename, pipe):
    """
    Prüfung und Konvertierung in einem separaten Prozess.

    Dieser Prozess ist KEINE Sicherheitssandbox.
    """
    try:
        pipe.send(("status", "Private Arbeitskopie wird erstellt …"))
        create_working_copy(source_filename, working_filename)

        pipe.send(("status", "PDF-Struktur und aktive Inhalte werden geprüft …"))
        checked_page_count = inspect_pdf(working_filename)

        # Renderer erst nach der Vorprüfung laden.
        import pymupdf
        from PIL import Image
        from pptx import Presentation
        from pptx.util import Inches

        pipe.send((
            "status",
            "Vorprüfungen bestanden. Die Seiten werden gerendert …",
        ))

        presentation = Presentation()
        presentation.slide_width = Inches(20)
        presentation.slide_height = Inches(11.25)
        blank_layout = presentation.slide_layouts[6]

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
                    "Die Konvertierung wird vorsorglich gestoppt."
                )

            total = len(document)

            if total != checked_page_count:
                raise SafetyCheckError(
                    "Die PDF-Prüfer melden unterschiedliche Seitenzahlen."
                )

            if not 1 <= total <= MAX_PAGES:
                raise SafetyCheckError("Ungültige Seitenzahl.")

            pipe.send(("progress", 0, total))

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

                        slide = presentation.slides.add_slide(blank_layout)

                        with io.BytesIO() as buffer:
                            canvas.save(buffer, format="PNG")
                            buffer.seek(0)

                            slide.shapes.add_picture(
                                buffer,
                                left=0,
                                top=0,
                                width=presentation.slide_width,
                                height=presentation.slide_height,
                            )

                del pixmap
                pipe.send(("progress", index + 1, total))

        pipe.send(("status", "Präsentation wird temporär gespeichert …"))

        with open(output_filename, "xb") as output:
            presentation.save(output)
            output.flush()
            os.fsync(output.fileno())

        pipe.send(("ready",))

    except Exception as error:
        detail = str(error).strip()[:2500] or type(error).__name__

        try:
            pipe.send(("error", detail))
        except (BrokenPipeError, EOFError, OSError):
            pass

    finally:
        pipe.close()


class Application:
    def __init__(self, root):
        self.root = root
        self.context = mp.get_context("spawn")

        self.process = None
        self.connection = None
        self.workspace = None
        self.temporary_output = None
        self.output_path = None

        self.started_at = None
        self.stop_started_at = None
        self.stop_reason = None
        self.worker_result = None
        self.busy = False

        root.title("PDF zu PowerPoint – mit Sicherheitsvorprüfung")
        root.geometry("660x430")
        root.minsize(460, 400)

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

        limit_mib = MAX_PDF_BYTES // (1024 * 1024)

        ttk.Label(
            frame,
            text=(
                f"Grenzen: {limit_mib} MiB · {MAX_PAGES} Seiten · "
                f"{MAX_RUNTIME_SECONDS // 60} Minuten\n\n"
                "Die App führt keinen Virenscan durch. "
                "Vor jeder Konvertierung ist die Bestätigung "
                "eines vorherigen externen Scans erforderlich."
            ),
            wraplength=560,
        ).pack(anchor="w", pady=(0, 18))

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
            wraplength=560,
        ).pack(anchor="w")

        root.protocol("WM_DELETE_WINDOW", self.close)
        root.after(100, self.check_worker)

    def start(self):
        if self.busy:
            return

        selected_pdf = filedialog.askopenfilename(
            parent=self.root,
            title="PDF auswählen",
            filetypes=[("PDF-Dateien", "*.pdf")],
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

        # Es wird noch kein PDF-Parser aufgerufen.
        confirmed = messagebox.askyesno(
            "Vorherigen Virenscan und eigenes Risiko bestätigen",
            CONSENT_TEXT,
            icon="warning",
            default=messagebox.NO,
            parent=self.root,
        )

        if not confirmed:
            self.status.set(
                "Nicht gestartet: Die erforderliche Bestätigung fehlt."
            )
            return

        selected_output = filedialog.asksaveasfilename(
            parent=self.root,
            title="PowerPoint speichern",
            initialdir=str(pdf_path.parent),
            initialfile=f"{pdf_path.stem}.pptx",
            defaultextension=".pptx",
            filetypes=[("PowerPoint-Präsentation", "*.pptx")],
        )

        if not selected_output:
            return

        try:
            output_path = Path(selected_output).expanduser().absolute()

            if output_path.suffix.lower() != ".pptx":
                raise ValueError(
                    "Die Ausgabedatei muss die Endung .pptx haben."
                )

            if output_path.is_symlink():
                raise ValueError(
                    "Die Zieldatei darf keine symbolische Verknüpfung sein."
                )

            if output_path.resolve() == pdf_path:
                raise ValueError(
                    "Quell- und Zieldatei müssen verschieden sein."
                )

            if output_path.exists():
                if not output_path.is_file():
                    raise ValueError(
                        "Der Zielpfad ist keine reguläre Datei."
                    )

                if os.path.samefile(pdf_path, output_path):
                    raise ValueError(
                        "Quell- und Zieldatei müssen verschieden sein."
                    )

                if not messagebox.askyesno(
                    "Datei ersetzen?",
                    (
                        f"Diese Datei existiert bereits:\n\n{output_path}\n\n"
                        "Soll sie nach erfolgreicher Konvertierung "
                        "ersetzt werden?"
                    ),
                    default=messagebox.NO,
                    parent=self.root,
                ):
                    return

            self.output_path = output_path

            # Private Arbeitsablage im Zielordner.
            # Dadurch liegt auch die temporäre PPTX auf demselben
            # Dateisystem wie die spätere Zieldatei.
            self.workspace = tempfile.TemporaryDirectory(
                prefix=".pdf-to-pptx-",
                dir=str(output_path.parent),
            )

            working_path = Path(self.workspace.name) / "input.pdf"
            self.temporary_output = (
                Path(self.workspace.name) / "presentation.pptx"
            )

            receiver, sender = self.context.Pipe(duplex=False)
            self.connection = receiver

            self.process = self.context.Process(
                target=convert_worker,
                args=(
                    str(pdf_path),
                    str(working_path),
                    str(self.temporary_output),
                    sender,
                ),
                daemon=True,
            )

            try:
                self.process.start()
            finally:
                sender.close()

        except Exception as error:
            cleanup_error = self.release_resources()
            detail = str(error)

            if cleanup_error:
                detail += f"\n\n{cleanup_error}"

            messagebox.showerror(
                "Start fehlgeschlagen",
                detail,
                parent=self.root,
            )
            return

        self.started_at = time.monotonic()
        self.stop_started_at = None
        self.stop_reason = None
        self.worker_result = None
        self.busy = True

        self.start_button.config(state="disabled")
        self.cancel_button.config(state="normal")
        self.progress["value"] = 0
        self.status.set("Verarbeitung wird gestartet …")

    def cancel(self):
        if self.busy and self.stop_reason is None:
            self.request_stop("Die Verarbeitung wurde abgebrochen.")

    def request_stop(self, reason):
        self.stop_reason = reason
        self.stop_started_at = time.monotonic()
        self.cancel_button.config(state="disabled")
        self.status.set("Arbeitsprozess wird beendet …")

        if self.process is not None and self.process.is_alive():
            self.process.terminate()

    def read_worker_events(self):
        if self.connection is None:
            return

        try:
            while self.connection.poll():
                event = self.connection.recv()
                kind = event[0]

                if kind == "status" and self.stop_reason is None:
                    self.status.set(event[1])

                elif kind == "progress" and self.stop_reason is None:
                    current, total = event[1], event[2]
                    self.progress["maximum"] = total
                    self.progress["value"] = current
                    self.status.set(
                        f"Seite {current} von {total} verarbeitet …"
                    )

                elif kind == "ready":
                    self.worker_result = ("ready",)

                elif kind == "error":
                    self.worker_result = ("error", event[1])

        except (EOFError, OSError):
            self.connection.close()
            self.connection = None

    def check_worker(self):
        try:
            if self.busy and self.process is not None:
                self.read_worker_events()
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
                    and now - self.stop_started_at > 2
                ):
                    self.process.kill()

                if not self.process.is_alive():
                    self.process.join()
                    self.read_worker_events()
                    self.finish()

        finally:
            self.root.after(100, self.check_worker)

    def finish(self):
        output_path = self.output_path
        success = False
        error = None

        try:
            if self.stop_reason is not None:
                error = self.stop_reason

            elif self.process.exitcode != 0:
                error = (
                    "Der Arbeitsprozess wurde unerwartet beendet.\n\n"
                    "Mögliche Ursachen sind eine beschädigte PDF, "
                    "Speichermangel oder ein Bibliotheksfehler. "
                    "Die Verarbeitung gilt nicht als erfolgreich."
                )

            elif self.worker_result is None:
                error = (
                    "Es wurde kein vollständiges Prüfergebnis "
                    "zurückgegeben. Die Verarbeitung gilt "
                    "nicht als erfolgreich."
                )

            elif self.worker_result[0] == "error":
                error = self.worker_result[1]

            else:
                if (
                    self.temporary_output is None
                    or not self.temporary_output.is_file()
                    or self.temporary_output.stat().st_size == 0
                ):
                    raise ValueError(
                        "Es wurde keine vollständige Präsentation erzeugt."
                    )

                # Erneute Rückfrage direkt vor der tatsächlichen Ersetzung.
                if output_path.exists() or output_path.is_symlink():
                    if (
                        output_path.is_symlink()
                        or not output_path.is_file()
                    ):
                        raise ValueError(
                            "Der Zielpfad ist inzwischen keine "
                            "reguläre Datei mehr."
                        )

                    if not messagebox.askyesno(
                        "Ersetzen bestätigen",
                        (
                            "Am Ziel ist eine Datei vorhanden:\n\n"
                            f"{output_path}\n\n"
                            "Soll die fertige Präsentation diese Datei "
                            "jetzt ersetzen?"
                        ),
                        default=messagebox.NO,
                        parent=self.root,
                    ):
                        error = (
                            "Speichern abgebrochen. "
                            "Die vorhandene Datei wurde nicht ersetzt."
                        )

                if error is None:
                    os.replace(self.temporary_output, output_path)
                    self.temporary_output = None
                    success = True

        except Exception as exception:
            error = f"Speichern fehlgeschlagen:\n{exception}"

        cleanup_error = self.release_resources()

        self.busy = False
        self.start_button.config(state="normal")
        self.cancel_button.config(state="disabled")

        if success:
            self.status.set("Fertig. Die Präsentation wurde gespeichert.")

            messagebox.showinfo(
                "Konvertierung abgeschlossen",
                (
                    f"Gespeichert:\n{output_path}\n\n"
                    "Die PDF hat die implementierten Vorprüfungen "
                    "bestanden. Das ist keine Garantie für "
                    "Schadsoftwarefreiheit.\n\n"
                    "Die App hat keinen Virenscan durchgeführt."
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

        if cleanup_error:
            messagebox.showwarning(
                "Temporäre Dateien",
                cleanup_error,
                parent=self.root,
            )

    def release_resources(self):
        cleanup_error = None

        if self.connection is not None:
            self.connection.close()
            self.connection = None

        if self.process is not None:
            try:
                self.process.close()
            except ValueError:
                pass
            self.process = None

        if self.workspace is not None:
            workspace_name = self.workspace.name

            try:
                self.workspace.cleanup()
            except OSError as error:
                cleanup_error = (
                    "Die temporäre Arbeitsablage konnte nicht "
                    "vollständig gelöscht werden:\n\n"
                    f"{workspace_name}\n\n{error}"
                )

            self.workspace = None

        self.temporary_output = None
        self.output_path = None

        return cleanup_error

    def close(self):
        if self.busy:
            if self.stop_reason is not None:
                messagebox.showinfo(
                    "Verarbeitung wird beendet",
                    "Bitte warte, bis der Arbeitsprozess beendet ist.",
                    parent=self.root,
                )
                return

            if messagebox.askyesno(
                "Verarbeitung abbrechen?",
                (
                    "Soll die laufende Verarbeitung abgebrochen werden?\n"
                    "Anschließend kannst du das Fenster schließen."
                ),
                default=messagebox.NO,
                parent=self.root,
            ):
                self.cancel()
            return

        self.root.destroy()


if __name__ == "__main__":
    # Für mit PyInstaller gebaute Anwendungen erforderlich.
    mp.freeze_support()

    root = tk.Tk()
    Application(root)
    root.mainloop()
