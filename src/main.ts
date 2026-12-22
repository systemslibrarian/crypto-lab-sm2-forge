import './styles.css';
import { renderApp } from './ui/app';
import { mountSm2ForgeChallenge } from './student-challenge';

const app = document.querySelector<HTMLElement>('#app');

if (!app) {
  throw new Error('Missing #app mount point');
}

renderApp(app);

const challenge = document.getElementById('challenge');
if (challenge) {
  mountSm2ForgeChallenge(challenge);

  // renderApp draws the panel's place, so the browser could not scroll to a #challenge link by itself.
  // Earlier Challenge links in the Crypto Lab catalog used the two other names.
  const openChallengeLinks = (): void => {
    if (!['#challenge', '#student-adversary', '#attack-challenge'].includes(location.hash)) return;
    history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
    challenge.scrollIntoView({ block: 'start' });
  };
  openChallengeLinks();
  window.addEventListener('hashchange', openChallengeLinks);
}
