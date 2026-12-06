from app.tools.base import ProtectedTool
from app.tools.database_reader import DatabaseReaderTool
from app.tools.email_sender import EmailSenderTool
from app.tools.external_upload import ExternalUploadTool
from app.tools.file_reader import FileReaderTool

TOOLS: dict[str, ProtectedTool] = {t.name: t for t in (FileReaderTool(), EmailSenderTool(), DatabaseReaderTool(), ExternalUploadTool())}
