"""Локальное исполнение доверенного lab5.ipynb без сокетов Jupyter."""
from pathlib import Path
import nbformat as nb
from IPython.core.interactiveshell import InteractiveShell
from IPython.utils.capture import capture_output
from matplotlib_inline.backend_inline import configure_inline_support

path = Path(__file__).with_name('lab5.ipynb')
doc = nb.read(path, as_version=4)
shell = InteractiveShell.instance()
configure_inline_support(shell, 'inline')
for i, cell in enumerate(doc.cells):
    if cell.cell_type != 'code':
        continue
    print('Ячейка', i+1, flush=True)
    with capture_output() as out:
        result = shell.run_cell(cell.source, store_history=True)
    result.raise_error()
    cell.execution_count = result.execution_count
    cell.outputs = [nb.v4.new_output('stream', name=name, text=value)
                    for name, value in [('stdout',out.stdout),('stderr',out.stderr)] if value]
    for obj in out.outputs:
        cell.outputs.append(nb.v4.new_output('display_data', data=obj.data, metadata=obj.metadata))
nb.validate(doc)
nb.write(doc,path)
