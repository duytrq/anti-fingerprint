const fs = require('node:fs');
const path = require('node:path');

const extension = path.resolve(process.argv[2]);
const read = (file) => JSON.parse(fs.readFileSync(path.join(extension, file), 'utf8'));
const detector = require(path.join(extension, 'js/wappalyzer.js'));
detector.setCategories(read('categories.json'));
detector.setTechnologies(Object.assign({}, ...fs.readdirSync(path.join(extension, 'technologies'))
    .filter((file) => file.endsWith('.json'))
    .map((file) => read(path.join('technologies', file)))));

const samples = JSON.parse(fs.readFileSync(0, 'utf8'));
const names = samples.map((sample) =>
    detector.resolve(detector.analyze(sample)).map((match) => match.name).sort());
process.stdout.write(JSON.stringify(names));
