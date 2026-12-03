import io
import queue
import threading
from pathlib import Path

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import pymupdf
from PIL import Image
from pptx import Presentation
from pptx.util import Inches


TARGET_WIDTH = 1920
TARGET_HEIGHT = 1080


def convert_pdf(pdf_path, output_path, events):
    """Konvertiert jede PDF-Seite in eine bildbasierte PowerPoint-Folie."""
    try:
        presentation = Presentation()

        # 16:9, entsprechend 1920 × 1080 bei 96 Pixeln pro Zoll.
        presentation.slide_width = Inches(20)
        presentation.slide_height = Inches(11.25)

        blank_layout = presentation.slide_layouts[6]

        with pymupdf.open(pdf_path) as document:
            if document.needs_pass:
                raise ValueError(
                    "Die PDF ist passwortgeschützt. "
                    "Bitte zuerst eine ungeschützte Kopie erstellen."
                )

            total = len(document)
            if total == 0:
                raise ValueError("Die PDF enthält keine Seiten.")

            for index, page in enumerate(document):
                rect = page.rect

                if rect.width <= 0 or rect.height <= 0:
                    raise ValueError(
                        f"Seite {index + 1} hat ungültige Abmessungen."
                    )

                # Seitenverhältnis beibehalten und in Full HD einpassen.
                scale = min(
                    TARGET_WIDTH / rect.width,
                    TARGET_HEIGHT / rect.height,
                )

                pixmap = page.get_pixmap(
                    matrix=pymupdf.Matrix(scale, scale),
                    colorspace=pymupdf.csRGB,
                    alpha=False,
                    annots=True,
                )

                image = Image.frombytes(
                    "RGB",
                    (pixmap.width, pixmap.height),
                    pixmap.samples,
                )

                # Eventuelle Rundungsabweichungen beim Rendern korrigieren.
                image.thumbnail(
                    (TARGET_WIDTH, TARGET_HEIGHT),
                    Image.Resampling.LANCZOS,
                )

                # Exakt 1920 × 1080 Pixel, mit weißen Rändern falls nötig.
                canvas = Image.new(
                    "RGB",
                    (TARGET_WIDTH, TARGET_HEIGHT),
                    "white",
                )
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

                events.put(("progress", index + 1, total))

        presentation.save(str(output_path))
        events.put(("done", str(output_path)))

    except Exception as error:
        events.put(("error", str(error)))


class Application:
    def __init__(self, root):
        self.root = root
        self.events = queue.Queue()
        self.busy = False

        root.title("PDF zu PowerPoint – Full HD")
        root.geometry("580x270")
        root.minsize(440, 250)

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
                "Eine PDF-Seite pro Folie · 1920 × 1080 Pixel\n"
                "Ohne Verzerrung · Weiße Ränder bei Bedarf"
            ),
        ).pack(anchor="w", pady=(10, 18))

        self.button = ttk.Button(
            frame,
            text="PDF auswählen und konvertieren",
            command=self.start,
        )
        self.button.pack(anchor="w")

        self.progress = ttk.Progressbar(
            frame,
            mode="determinate",
        )
        self.progress.pack(fill="x", pady=(20, 8))

        self.status = tk.StringVar(value="Bereit.")
        ttk.Label(
            frame,
            textvariable=self.status,
            wraplength=500,
        ).pack(anchor="w")

        root.protocol("WM_DELETE_WINDOW", self.close)
        root.after(100, self.check_events)

    def start(self):
        pdf_path = filedialog.askopenfilename(
            title="PDF auswählen",
            filetypes=[("PDF-Dateien", "*.pdf")],
        )
        if not pdf_path:
            return

        output_path = filedialog.asksaveasfilename(
            title="PowerPoint speichern",
            initialdir=str(Path(pdf_path).parent),
            initialfile=f"{Path(pdf_path).stem}.pptx",
            defaultextension=".pptx",
            filetypes=[("PowerPoint-Präsentation", "*.pptx")],
        )
        if not output_path:
            return

        # Verhindert ein versehentliches Überschreiben der Quelldatei.
        if Path(pdf_path).resolve() == Path(output_path).resolve():
            messagebox.showerror(
                "Ungültiger Speicherort",
                "Quell- und Zieldatei müssen verschieden sein.",
            )
            return

        self.busy = True
        self.button.config(state="disabled")
        self.progress["value"] = 0
        self.status.set("PDF wird geöffnet …")

        threading.Thread(
            target=convert_pdf,
            args=(pdf_path, output_path, self.events),
            daemon=True,
        ).start()

    def check_events(self):
        try:
            while True:
                event = self.events.get_nowait()
                kind = event[0]

                if kind == "progress":
                    current, total = event[1], event[2]
                    self.progress["maximum"] = total
                    self.progress["value"] = current
                    self.status.set(
                        f"Seite {current} von {total} verarbeitet …"
                    )

                elif kind == "done":
                    self.busy = False
                    self.button.config(state="normal")
                    self.status.set("Fertig. PowerPoint wurde gespeichert.")
                    messagebox.showinfo(
                        "Konvertierung abgeschlossen",
                        f"Die PowerPoint-Datei wurde gespeichert:\n\n{event[1]}",
                    )

                elif kind == "error":
                    self.busy = False
                    self.button.config(state="normal")
                    self.status.set("Konvertierung fehlgeschlagen.")
                    messagebox.showerror("Fehler", event[1])

        except queue.Empty:
            pass

        self.root.after(100, self.check_events)

    def close(self):
        if self.busy:
            messagebox.showinfo(
                "Konvertierung läuft",
                "Bitte warte, bis die Konvertierung abgeschlossen ist.",
            )
            return

        self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    Application(root)
    root.mainloop()