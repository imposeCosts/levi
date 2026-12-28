export const getStaticProps = async () => ({ props: {}, revalidate: 60 });
export default function Isr() { return <p>isr-page</p>; }
