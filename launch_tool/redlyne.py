"""
Redlyne on one file: `python launch_tool/redlyne.py FILE`, with the options of
redlyne_engine.py (see --help).

This file only starts the engine. Python keeps the compiled form of a file that
is imported, but not of the one that it is told to run: started from here, the
engine doesn't have to be compiled every time.
"""
from redlyne_engine import main

if __name__ == "__main__":
    main()
