from setuptools import setup, find_packages

setup(
    name='loghawk',
    version='1.0.0',
    packages=find_packages(),
    install_requires=['click', 'rich'],
    entry_points={
        'console_scripts': [
            'loghawk=loghawk.cli:main',
        ],
    },
    author='Sanskar',
    description='Log analyzer and threat detector for web apps and systems',
)
